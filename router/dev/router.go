package dev

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	pb "github.com/on-keyday/kscale/protobuf/proto"
	"github.com/scrapli/scrapligo/driver/network"
	"github.com/scrapli/scrapligo/driver/options"
	"github.com/scrapli/scrapligo/platform"
	"github.com/scrapli/scrapligo/response"
	"github.com/scrapli/scrapligo/transport"
	"github.com/scrapli/scrapligo/util"
	"golang.org/x/crypto/ssh"
)

// Client はルーターへの接続設定と排他ロックを管理します
type Client struct {
	Host     string
	Username string
	Password string
	VIP      []netip.Addr
	mu       sync.Mutex // 同時実行を防ぐためのロック

	// 以下 3 つは、途中で失敗した SyncACL の記憶 (mu で保護)。この process の中だけで、
	// agent が再起動すると失われる: 当てない行をもう一度だけ試し、途中の ACL があっても
	// 他の ACL の保存を止めず、取り消した後に保存できていない変更を保存し直さない。
	//
	// cutOff: 失敗した変更の行 (ACL 名 -> "permit ..." / "no permit ...")。管理接続を切る
	// 行なら、当てるたびにルーターが再起動するので、その行を含む変更は二度しない。
	cutOff map[string]map[string]bool
	// halfMade: 変更を始めたまま、結果を保存できていない ACL。
	halfMade map[string]halfMade
	// armed: 最後に reload を予約し始めた ACL 名。変更を送る前に空に戻す。
	armed string
	// unconfirmed: reload を予約する command を送ったのに、予約できたと確かめられなかった
	// 回数 (続けて)。そのたびにルーターが理由なく再起動しうるので、maxUnconfirmed で止める。
	unconfirmed int

	newestMu sync.Mutex
	newest   map[string]uint64       // ACL ごとの、最後に届いた SyncACL の番号
	dial     func() (session, error) // nil なら connect (テスト用)
}

// halfMade は変更の前と、終わったときの ACL の内容 (aclLines)。
type halfMade struct{ before, after []string }

// session は SyncACL が使うルーターとの接続 (*network.Driver)。
type session interface {
	SendCommand(command string, opts ...util.Option) (*response.Response, error)
	SendConfigs(configs []string, opts ...util.Option) (*response.MultiResponse, error)
	Close() error
}

// NewClient は新しいRouter Clientを作成します
func NewClient(host, user, pass string) *Client {
	return &Client{
		Host:     host,
		Username: user,
		Password: pass,
	}
}

func (c *Client) SetHost(host string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setHostLocked(host)
}

func (c *Client) setHostLocked(host string) {
	if c.Host != host {
		c.cutOff, c.halfMade, c.armed, c.unconfirmed = nil, nil, "", 0 // 前のルーターのもの
	}
	c.Host = host
}

func (c *Client) SetUser(user string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Username = user
}
func (c *Client) SetPassword(pass string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Password = pass
}

// SetConnection は接続先と認証情報をまとめて設定します。空の値は、今の値のままにします。
// ただし、host が別のルーターに変わるのに password が空なら、何も変えずに拒否します。
// 今の password を新しい host に送ると、password を知らずに host だけを設定できる人が、
// 自分の host で受け取れてしまうためです。host が決まらないうちに設定された password
// (--router-host の無い --router-pass など) も、どのルーターのものか分からないので同じです。
func (c *Client) SetConnection(host, user, pass string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if host != "" && host != c.Host && pass == "" && c.Password != "" {
		if c.Host == "" {
			return fmt.Errorf("router client: the present password was set without a host, and is not sent to %s, which came without a password: set the password too (or start the router agent with --router-host next to --router-pass)", host)
		}
		return fmt.Errorf("router client: the host changes from %s to %s without a password, and the present one is not sent to another host: set the password too (or restart the router agent, without --router-pass, to drop it)", c.Host, host)
	}
	if host != "" {
		c.setHostLocked(host)
	}
	if user != "" {
		c.Username = user
	}
	if pass != "" {
		c.Password = pass
	}
	return nil
}

// SetVIP は、ACL の宛先にする IPv4 の VIP を vip に置き換えます。ACL は IPv4 のもの
// (ip access-list) なので、IPv6 の VIP では何も変えません: それを基準に差分を作ると、
// IPv4 の VIP の permit がすべて消えます。
func (c *Client) SetVIP(vip netip.Addr) {
	if !vip.Is4() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.VIP = []netip.Addr{vip}
}

// RemoveVIP は vip が設定されていれば外します。
func (c *Client) RemoveVIP(vip netip.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.VIP = slices.DeleteFunc(slices.Clone(c.VIP), func(a netip.Addr) bool { return a == vip })
}

// SyncACL は指定されたACLの中身を指定されたポートリストと同期させます
// 失敗時の自動ロールバック機能(reload in 5)を含みます
//
// ルーターは遠隔にあり、戻り先は保存済みの設定 (startup-config) だけなので:
//   - reload を予約できたと show reload で確かめてから、変更する。
//   - reload の予約がある間は、誰のものでも変更しない。自分の変更が途中で切れたなら
//     ルーターが自分で戻る。人の予約なら、人が作業中である。
//   - 予約を取り消して保存するのは、それが自分の予約で (reloadTag)、ACL が望みの内容に
//     揃い、新しくログインもできるときだけ。途中の内容は、他の ACL のためにも保存しない (halfMade)。
//   - 途中で失敗した変更の行は、もう一度当てない (cutOff)。
func (c *Client) SyncACL(aclName string, desiredPorts []*pb.PortInfo, dryRun bool, logger *slog.Logger) (*pb.ACLDiff, error) {
	superseded := func() bool { return false }
	if !dryRun {
		superseded = c.arrive(aclName)
	}
	// 1. ロックを取得（他のgoroutineが操作中の場合は待つ）
	c.mu.Lock()
	defer c.mu.Unlock()
	// 呼び出し元は待つのを諦めて送り直すことがある。待っている間に新しい要求が
	// 届いていたら、古い内容を後から適用しない。
	if superseded() {
		return nil, fmt.Errorf("router client: a newer sync of ACL %s arrived", aclName)
	}
	if len(c.VIP) == 0 {
		return nil, fmt.Errorf("router client: no VIP configured")
	}
	if len(c.VIP) > 1 {
		return nil, fmt.Errorf("router client: multiple VIPs configured, not supported")
	}

	var desiredAddrPorts []*pb.AddrPortInfo
	desiredAddrPorts = append(desiredAddrPorts, &pb.AddrPortInfo{
		Addr:  c.VIP[0],
		Ports: desiredPorts,
	})

	// 2. 接続確立
	d, err := c.open()
	if err != nil {
		return nil, fmt.Errorf("failed to connect: %w", err)
	}
	defer d.Close()

	// 3. 現状確認
	var reload reloadState
	var reloadErr error // 変更するときと、前の失敗の後始末にだけ問題になる
	if !dryRun {
		reload, reloadErr = c.showReload(d)
	}
	shown, err := c.showACL(d, aclName)
	if err != nil {
		return nil, fmt.Errorf("failed to get current acl: %w", err)
	}
	currentInfos, err := c.parseCurrentAclResponse(shown, logger)
	if err != nil {
		return nil, fmt.Errorf("failed to get current acl: %w", err)
	}
	current := c.aclLines(shown)
	if h, ok := c.halfMade[aclName]; ok && !dryRun && reloadErr == nil && !reload.scheduled && slices.Equal(current, h.before) {
		delete(c.halfMade, aclName) // ルーターが前の内容に戻った
	}

	// 4. 差分計算
	addCmds, removeCmds := c.calculateDiff(currentInfos, desiredAddrPorts)
	// 名前で表示される port (53 は "domain") は currentInfos に出ない。既にあるものを
	// 毎回足さない。望みに無いものが残っても消せないのは、以前からの制限。
	addCmds = slices.DeleteFunc(addCmds, func(l string) bool { return slices.Contains(current, l) })
	if len(addCmds) == 0 && len(removeCmds) == 0 {
		if !dryRun {
			if err := c.settle(d, aclName, current, reload, reloadErr, logger); err != nil {
				return nil, err
			}
		}
		// 変更なし
		return &pb.ACLDiff{
			Add:    []string{},
			Remove: []string{},
		}, nil
	}
	if dryRun {
		// DryRunモード: 変更内容を返すだけ
		return &pb.ACLDiff{
			Add:    addCmds,
			Remove: removeCmds,
		}, nil
	}
	changes := slices.Concat(removeCmds, addCmds) // 削除を先に実行
	switch {
	case reloadErr != nil:
		return nil, fmt.Errorf("ACL %s not changed: %w", aclName, reloadErr)
	case reload.scheduledFor(aclName) && c.armed == aclName:
		// 予約した直後に切れ、変更は送っていない。戻すものは無い。
		if err := c.cancelReload(d, reload.reason); err != nil {
			return nil, fmt.Errorf("ACL %s not changed: %w", aclName, err)
		}
	case reload.scheduledFor(aclName):
		return nil, fmt.Errorf("ACL %s not changed: an earlier change of it was cut off, and the router goes back to its saved configuration by the reload scheduled for that", aclName)
	case reload.scheduled:
		return nil, fmt.Errorf("ACL %s not changed: a reload is scheduled on the router that is not for this change (reason %q)", aclName, reload.reason)
	}
	for _, l := range changes {
		if c.cutOff[aclName][l] {
			return nil, fmt.Errorf("ACL %s not changed: a change with the line %q failed before, and is not tried again by itself, for each try can reload the router: declare other ports, make the change by hand, or restart the router agent to try once more", aclName, l)
		}
	}
	if c.unconfirmed >= maxUnconfirmed {
		return nil, fmt.Errorf("ACL %s not changed: %d times in a row it could not be confirmed that the router scheduled the reload that would take a bad change back, and each try can reload it: compare its show reload with what the router agent expects, or restart the agent to try again", aclName, c.unconfirmed)
	}
	if err := c.checkHalfMade(d, ""); err != nil {
		return nil, fmt.Errorf("ACL %s not changed: %w", aclName, err)
	}

	// 5. 安全装置セット (Reload in 5)。先に保存した今の設定が戻り先になる。
	if err := c.save(d); err != nil {
		return nil, fmt.Errorf("ACL %s not changed: failed to save the configuration to go back to: %w", aclName, err)
	}
	c.armed = aclName
	reason, err := c.setReloadTimer(d, 5, aclName)
	if err != nil {
		return nil, fmt.Errorf("ACL %s not changed: could not schedule the reload that would take a bad change back: %w", aclName, err)
	}

	// ここから先の失敗はルーターの再起動になりうる
	c.armed = ""
	after := slices.DeleteFunc(slices.Concat(current, addCmds), func(l string) bool { return slices.Contains(removeCmds, "no "+l) })
	slices.Sort(after)
	after = slices.Compact(after) // 同じ port が 2 回宣言されていても、aclLines と比べられるように
	if c.halfMade == nil {
		c.halfMade, c.cutOff = map[string]halfMade{}, map[string]map[string]bool{}
	}
	c.halfMade[aclName] = halfMade{before: current, after: after}
	if c.cutOff[aclName] == nil {
		c.cutOff[aclName] = map[string]bool{}
	}
	for _, l := range changes {
		c.cutOff[aclName][l] = true
	}

	// 6. 設定変更実行
	// ACLコンフィグ作成
	configLines := append([]string{"ip access-list extended " + aclName}, changes...)

	logger.Info("[Router] Applying changes to ACL", "host", c.Host, "acl", aclName, "adds", addCmds, "removes", removeCmds)
	resp, err := d.SendConfigs(configLines)
	if err == nil && resp.Failed != nil {
		err = resp.Failed // ルーターが行を拒否した: ACL は途中の内容
	}
	if err != nil && (errors.Is(err, util.ErrPrivilegeError) || resp != nil && resp.Failed != nil) {
		// 接続は生きていて、送った行の処理も終わっている。ACL が元のままなら (人が設定を
		// lock している、最初の行から拒否された)、再起動させる理由は無い。
		if shown, serr := c.showACL(d, aclName); serr == nil && slices.Equal(c.aclLines(shown), current) {
			if cerr := c.cancelReload(d, reason); cerr == nil {
				delete(c.halfMade, aclName)
				for _, l := range changes {
					delete(c.cutOff[aclName], l)
				}
				return nil, fmt.Errorf("ACL %s not changed: the router did not take the change: %w", aclName, err)
			}
		}
	}
	if err != nil {
		// 設定投入失敗
		// reload cancel は実行せず、呼び出し元にエラーを返す（ルーターは5分後に再起動して戻る）
		return nil, fmt.Errorf("the change of ACL %s was cut off (the router goes back by a reload within 5 minutes): %w", aclName, err)
	}

	logger.Info("[Router] Config applied, waiting to confirm", "host", c.Host, "acl", aclName)

	// 7. 疎通確認 (簡易チェック)
	// 特権モードが維持できているか確認
	if _, err := d.SendCommand("show privilege"); err != nil {
		return nil, fmt.Errorf("lost the connection after the change of ACL %s (the router goes back by a reload within 5 minutes unless a retry gets in): %w", aclName, err)
	}

	// 今の接続は、変更の前から通っているだけかもしれない。これから直しに入れるかは、
	// 新しくログインして確かめる。一時的に入れないだけなら、次の SyncACL が後始末をする。
	if err := c.checkLogin(); err != nil {
		return nil, fmt.Errorf("no new login after the change of ACL %s (the router goes back by a reload within 5 minutes unless a retry gets in): %w", aclName, err)
	}

	logger.Info("[Router] Config confirmed, cancelling reload", "host", c.Host, "acl", aclName)

	// 8. 安全装置解除 (Reload Cancel) & 保存
	if err := c.cancelReloadAndSave(d, reason); err != nil {
		return nil, fmt.Errorf("ACL %s changed, but not for good: %w", aclName, err)
	}
	c.settled(aclName, after)

	return &pb.ACLDiff{
		Add:    addCmds,
		Remove: removeCmds,
	}, nil
}

// settle は、aclName が望みの内容 (current) に揃っているときに、途中で切れた SyncACL の
// 後始末をする。ログインし直せたので、今の内容は管理接続を切っていない。
// 予約を残すと、成功と答えた後にルーターが再起動し、保存済みの古い ACL に戻る。
func (c *Client) settle(d session, aclName string, current []string, reload reloadState, reloadErr error, logger *slog.Logger) error {
	h, unsaved := c.halfMade[aclName]
	unsaved = unsaved && !slices.Equal(current, h.before) // 前の内容に戻ったなら、保存済み
	ours := reload.scheduledFor(aclName)
	if ours || unsaved {
		if err := c.checkHalfMade(d, aclName); err != nil {
			return fmt.Errorf("ACL %s is as declared, but not saved: %w", aclName, err)
		}
	}
	switch {
	case ours:
		if err := c.cancelReloadAndSave(d, reload.reason); err != nil {
			return fmt.Errorf("ACL %s is as declared, but not for good: %w", aclName, err)
		}
		logger.Info("[Router] Cancelled the reload a cut-off change left", "host", c.Host, "acl", aclName)
	case unsaved && reloadErr != nil:
		return fmt.Errorf("ACL %s is as declared, but a cut-off change may have left a reload that takes it back: %w", aclName, reloadErr)
	case unsaved && reload.scheduled:
		return fmt.Errorf("ACL %s is as declared, but a reload is scheduled (reason %q) that may take it back; it is not known to be this agent's, so it is left alone", aclName, reload.reason)
	case unsaved: // 予約は取り消せたが保存できていない、または人が直した
		if err := c.save(d); err != nil {
			return fmt.Errorf("ACL %s is as declared, but not saved: %w", aclName, err)
		}
	}
	c.settled(aclName, current)
	return nil
}

// settled は、aclName が current で落ち着いたことを記録する。cutOff の行のうち、
// current に反映されているものは、管理接続を切らないと分かった。
func (c *Client) settled(aclName string, current []string) {
	delete(c.halfMade, aclName)
	for l := range c.cutOff[aclName] {
		gone, isRemove := strings.CutPrefix(l, "no ")
		if slices.Contains(current, gone) != isRemove {
			delete(c.cutOff[aclName], l)
		}
	}
}

// checkHalfMade は、保存してはいけない途中の内容の ACL があればエラーを返す (except は
// 見ない)。reload で戻った ACL と、最後まで変わっていた ACL は、保存してよい。
func (c *Client) checkHalfMade(d session, except string) error {
	for name, h := range c.halfMade {
		if name == except {
			continue
		}
		shown, err := c.showACL(d, name)
		if err != nil {
			return fmt.Errorf("ACL %s, whose change was cut off, cannot be read: %w", name, err)
		}
		switch now := c.aclLines(shown); {
		case slices.Equal(now, h.before):
			delete(c.halfMade, name)
		case !slices.Equal(now, h.after):
			return fmt.Errorf("a change of ACL %s was cut off halfway, and saving the configuration would keep it so: put that ACL right by hand (as declared, or as it was) or reload the router", name)
		}
	}
	return nil
}

// arrive は aclName への要求が届いたことを記録し、後から別の要求が届いたかを返す関数を返す。
func (c *Client) arrive(aclName string) (superseded func() bool) {
	c.newestMu.Lock()
	defer c.newestMu.Unlock()
	if c.newest == nil {
		c.newest = map[string]uint64{}
	}
	c.newest[aclName]++
	mine := c.newest[aclName]
	return func() bool {
		c.newestMu.Lock()
		defer c.newestMu.Unlock()
		return c.newest[aclName] != mine
	}
}

func (c *Client) open() (session, error) {
	if c.dial != nil {
		return c.dial()
	}
	return c.connect()
}

// 内部メソッド: 接続
func (c *Client) connect() (*network.Driver, error) {
	keyExchanges := []string{
		ssh.InsecureKeyExchangeDH14SHA1,
		ssh.InsecureKeyExchangeDH1SHA1,
		ssh.InsecureKeyExchangeDHGEXSHA1,
	}
	p, err := platform.NewPlatform(
		"cisco_iosxe",
		c.Host,
		options.WithTransportType(transport.StandardTransport),
		options.WithAuthNoStrictKey(),
		options.WithAuthUsername(c.Username),
		options.WithAuthPassword(c.Password),
		// 古い機器向けにタイムアウトを長めに設定
		options.WithTimeoutSocket(30*time.Second),
		options.WithStandardTransportExtraKexs(keyExchanges),
	)
	if err != nil {
		return nil, err
	}

	d, err := p.GetNetworkDriver()
	if err != nil {
		return nil, err
	}

	if err = d.Open(); err != nil {
		return nil, err
	}

	return d, nil
}

func (c *Client) GetCurrentACLPorts(aclName string, logger *slog.Logger) ([]*pb.AddrPortInfo, error) {
	// 1. ロックを取得（他のgoroutineが操作中の場合は待つ）
	c.mu.Lock()
	defer c.mu.Unlock()

	// 2. 接続確立
	d, err := c.open()
	if err != nil {
		return nil, fmt.Errorf("failed to connect: %w", err)
	}
	defer d.Close()

	// 3. 現状確認
	return c.getCurrentAclPorts(d, aclName, logger)
}

// 内部メソッド: ACL現状取得
func (c *Client) getCurrentAclPorts(d session, aclName string, logger *slog.Logger) ([]*pb.AddrPortInfo, error) {
	shown, err := c.showACL(d, aclName)
	if err != nil {
		return nil, err
	}
	return c.parseCurrentAclResponse(shown, logger)
}

func (c *Client) showACL(d session, aclName string) (string, error) {
	resp, err := d.SendCommand("show access-lists " + aclName)
	if err != nil {
		return "", err
	}
	return resp.Result, nil
}

var reACLNamedPort = regexp.MustCompile(`permit (tcp|udp) (any|host \S+) host (\S+) eq\s+([a-z][\w-]*)`)

// aclLines は show access-lists の内容を aclEntry の形の行にする (整列済み)。
// parseCurrentAclResponse が読まない、名前で表示される port も含む。
func (c *Client) aclLines(shown string) []string {
	var lines []string
	infos, _ := c.parseCurrentAclResponse(shown, nil) // エラーを返すことは無い
	for _, a := range infos {
		for _, p := range a.Ports {
			lines = append(lines, aclEntry(a.Addr.String(), p))
		}
	}
	for _, m := range reACLNamedPort.FindAllStringSubmatch(shown, -1) {
		if n, ok := iosPortNames[m[1]+" "+m[4]]; ok {
			lines = append(lines, fmt.Sprintf("permit %s %s host %s eq %d", m[1], m[2], m[3], n))
		}
	}
	slices.Sort(lines)
	return slices.Compact(lines)
}

// iosPortNames は、portNameToNum が知らない、IOS が番号の代わりに表示する名前。
var iosPortNames = map[string]int{
	"tcp bgp": 179, "tcp chargen": 19, "tcp cmd": 514, "tcp daytime": 13, "tcp discard": 9,
	"tcp domain": 53, "tcp echo": 7, "tcp exec": 512, "tcp finger": 79, "tcp ftp": 21,
	"tcp ftp-data": 20, "tcp gopher": 70, "tcp hostname": 101, "tcp ident": 113, "tcp irc": 194,
	"tcp klogin": 543, "tcp kshell": 544, "tcp login": 513, "tcp lpd": 515, "tcp msrpc": 135,
	"tcp nntp": 119, "tcp pim-auto-rp": 496, "tcp pop2": 109, "tcp pop3": 110, "tcp smtp": 25,
	"tcp sunrpc": 111, "tcp tacacs": 49, "tcp talk": 517, "tcp time": 37, "tcp uucp": 540,
	"tcp whois": 43,
	"udp biff":  512, "udp bootpc": 68, "udp bootps": 67, "udp discard": 9, "udp dnsix": 195,
	"udp domain": 53, "udp echo": 7, "udp isakmp": 500, "udp mobile-ip": 434, "udp nameserver": 42,
	"udp netbios-dgm": 138, "udp netbios-ns": 137, "udp netbios-ss": 139, "udp non500-isakmp": 4500,
	"udp ntp": 123, "udp pim-auto-rp": 496, "udp rip": 520, "udp snmp": 161, "udp snmptrap": 162,
	"udp sunrpc": 111, "udp syslog": 514, "udp tacacs": 49, "udp talk": 517, "udp tftp": 69,
	"udp time": 37, "udp who": 513, "udp xdmcp": 177,
}

// 内部メソッド: ACLレスポンス解析
func (c *Client) parseCurrentAclResponse(resp string, logger *slog.Logger) ([]*pb.AddrPortInfo, error) {
	var ports []*pb.AddrPortInfo
	// 送信元は any か host <ip> (open_port の "proto:port@<ip>")。
	re := regexp.MustCompile(`permit (tcp|udp) (any|host [^\s]+) host ([^\s]+) eq\s+(\w+)`)
	// icmp echo permits (VIP ping 用) は eq <port> を持たない別形式。parse できない行は
	// diff から見えず「消せない・毎 sync 再 add」になるので、管理対象の形は必ず拾う。
	reIcmp := regexp.MustCompile(`permit (icmp) (any|host [^\s]+) host ([^\s]+) echo(\s|$)`)

	// source parses the "any" / "host <ip>" group; ok=false for a source this client
	// never renders (such a line is left alone, as before).
	source := func(s string) (string, bool) {
		if s == "any" {
			return "", true
		}
		a, err := netip.ParseAddr(strings.TrimPrefix(s, "host "))
		if err != nil || !a.Is4() {
			return "", false
		}
		return a.String(), true
	}

	add := func(addr netip.Addr, proto string, portNum uint16, src string) {
		for p := range ports {
			if ports[p].Addr == addr {
				ports[p].Ports = append(ports[p].Ports, &pb.PortInfo{Port: portNum, Protocol: proto, Source: src})
				return
			}
		}
		ports = append(ports, &pb.AddrPortInfo{
			Addr:  addr,
			Ports: []*pb.PortInfo{{Port: portNum, Protocol: proto, Source: src}},
		})
	}

	lines := strings.Split(resp, "\n")
	for _, line := range lines {
		//logger.Info("[Router] ACL Line", "line", line) // デバッグ用ログ
		if matches := re.FindStringSubmatch(line); len(matches) > 4 {
			src, ok := source(matches[2])
			if !ok {
				continue
			}
			addr, err := netip.ParseAddr(matches[3])
			if err != nil {
				continue
			}
			portNum, ok := c.portNameToNum(matches[4])
			if !ok {
				continue
			}
			add(addr, matches[1], uint16(portNum), src)
		} else if matches := reIcmp.FindStringSubmatch(line); len(matches) > 3 {
			src, ok := source(matches[2])
			if !ok {
				continue
			}
			addr, err := netip.ParseAddr(matches[3])
			if err != nil {
				continue
			}
			add(addr, "icmp", 0, src)
		}
	}
	return ports, nil
}

// aclEntry renders one permit line for a PortInfo: icmp (Port-0 sentinel) has no
// port and permits echo requests only; tcp/udp use the eq <port> form. The source
// is "any", or "host <ip>" when the PortInfo names one.
func aclEntry(addr string, p *pb.PortInfo) string {
	src := "any"
	if p.Source != "" {
		src = "host " + p.Source
	}
	if p.Protocol == "icmp" {
		return fmt.Sprintf("permit icmp %s host %s echo", src, addr)
	}
	return fmt.Sprintf("permit %s %s host %s eq %d", p.Protocol, src, addr, p.Port)
}

// samePort: one ACL entry per (protocol, port, source).
func samePort(a, b *pb.PortInfo) bool {
	return a.Port == b.Port && a.Protocol == b.Protocol && a.Source == b.Source
}

// 内部メソッド: 差分計算
func (c *Client) calculateDiff(current []*pb.AddrPortInfo, desired []*pb.AddrPortInfo) (adds []string, removes []string) {
	// 削除リスト作成
	for _, cur := range current {
		addrExists := false
		for _, des := range desired {
			if cur.Addr != des.Addr {
				continue
			}
			addrExists = true
			for _, curPort := range cur.Ports {
				exists := false
				for _, desPort := range des.Ports {
					if samePort(curPort, desPort) {
						exists = true
						break
					}
				}
				if !exists {
					removes = append(removes, "no "+aclEntry(cur.Addr.String(), curPort))
				}
			}
		}
		if !addrExists {
			// アドレス自体が存在しない場合、全ポートを削除
			for _, curPort := range cur.Ports {
				removes = append(removes, "no "+aclEntry(cur.Addr.String(), curPort))
			}
		}
	}

	// 追加リスト作成
	for _, des := range desired {
		exists := false
		for _, cur := range current {
			if des.Addr == cur.Addr {
				exists = true
				for _, desPort := range des.Ports {
					portExists := false
					for _, curPort := range cur.Ports {
						if samePort(desPort, curPort) {
							portExists = true
							break
						}
					}
					if !portExists {
						adds = append(adds, aclEntry(des.Addr.String(), desPort))
					}
				}
				break
			}
		}
		if !exists {
			// アドレス自体が存在しない場合、全ポートを追加
			for _, desPort := range des.Ports {
				adds = append(adds, aclEntry(des.Addr.String(), desPort))
			}
		}
	}
	return adds, removes
}

const maxUnconfirmed = 2

// reloadState は show reload の内容。
type reloadState struct {
	scheduled bool
	reason    string // 予約の理由 (表示が無ければ空)
}

// reloadTag は SyncACL が aclName の変更のために予約する reload の理由。
func reloadTag(aclName string) string { return "kscale-acl-" + aclName }

func (r reloadState) scheduledFor(aclName string) bool {
	// "reason" を語として読まない IOS では、理由が "reason <tag>" になる。
	return r.scheduled && strings.TrimPrefix(r.reason, "reason ") == reloadTag(aclName)
}

var (
	reReloadNone      = regexp.MustCompile(`(?i)no reload is scheduled`)
	reReloadScheduled = regexp.MustCompile(`(?i)reload scheduled (for|in|at)\b`)
	reReloadReason    = regexp.MustCompile(`(?im)^\s*reload reason:[ \t]*(.*?)\s*$`)
)

// showReload は reload の予約を調べる。どちらとも読めない出力はエラーにする。
func (c *Client) showReload(d session) (reloadState, error) {
	var out string
	for range 2 { // 前のコマンドの残りを読んだときのために、もう一度だけ聞く
		resp, err := d.SendCommand("show reload")
		if err != nil {
			return reloadState{}, fmt.Errorf("show reload: %w", err)
		}
		out = resp.Result
		none, scheduled := reReloadNone.MatchString(out), reReloadScheduled.MatchString(out)
		if none == scheduled {
			continue
		}
		st := reloadState{scheduled: scheduled}
		if m := reReloadReason.FindStringSubmatch(out); scheduled && m != nil {
			st.reason = m[1]
		}
		return st, nil
	}
	return reloadState{}, fmt.Errorf("cannot tell from show reload whether a reload is scheduled: %q", out)
}

// 内部メソッド: Reload予約。予約できたことを確かめ、表示された理由を返す。未保存の変更が
// あると IOS は "Save? [yes/no]" を聞く。ここでは答えないので、SendCommand が時間切れで
// 失敗する。
func (c *Client) setReloadTimer(d session, minutes int, aclName string) (reason string, err error) {
	// 保存している間に人が予約したものを、上書きしない。
	st, err := c.showReload(d)
	if err != nil {
		return "", err
	}
	if st.scheduled {
		return "", fmt.Errorf("another reload was scheduled meanwhile (reason %q)", st.reason)
	}
	// 理由を付けて予約する。この書き方を受け付けないルーターでは、理由なしで予約する
	// (後の SyncACL は、その予約を自分のものと分からないので、取り消さない)。
	for _, arg := range []string{" reason " + reloadTag(aclName), ""} {
		cmd := fmt.Sprintf("reload in %d%s\n", minutes, arg) // 改行を送って確認プロンプトをスキップ
		c.unconfirmed++                                      // 予約されたかもしれない。確かめられたら 0 に戻す
		if _, err := d.SendCommand(cmd); err != nil {
			return "", err
		}
		if st, err = c.showReload(d); err != nil {
			// 予約されていれば、何も変えていないのにルーターが再起動する。直前には予約が
			// 無かったので、あるとすればこれである。
			if _, cerr := d.SendCommand("reload cancel"); cerr != nil {
				err = fmt.Errorf("%w; and reload cancel failed (%v): the router may reload within %d minutes", err, cerr, minutes)
			}
			return "", err
		}
		c.unconfirmed = 0
		if st.scheduled {
			return st.reason, nil
		}
	}
	return "", fmt.Errorf("the router took the command, but show reload names no reload")
}

// cancelReload は、理由が reason の予約を取り消し、取り消せたことを確かめる。別の予約に
// 代わっていたら、人のものなので取り消さない。
func (c *Client) cancelReload(d session, reason string) error {
	st, err := c.showReload(d)
	if err != nil {
		return err
	}
	if !st.scheduled {
		return nil
	}
	if st.reason != reason {
		return fmt.Errorf("another reload took the place of this change's (reason %q): it is left alone, and nothing is saved", st.reason)
	}
	if _, err := d.SendCommand("reload cancel"); err != nil {
		return fmt.Errorf("reload cancel: %w", err)
	}
	if st, err = c.showReload(d); err != nil {
		return err
	}
	if st.scheduled {
		return fmt.Errorf("the reload is still scheduled after reload cancel")
	}
	return nil
}

// 内部メソッド: Reloadキャンセルと保存
func (c *Client) cancelReloadAndSave(d session, reason string) error {
	if err := c.cancelReload(d, reason); err != nil {
		return err
	}
	if err := c.save(d); err != nil {
		return fmt.Errorf("the reload is cancelled, but the configuration is not saved: %w", err)
	}
	return nil
}

// checkLogin は、新しい接続でログインしてコマンドを実行できることを確かめる。
func (c *Client) checkLogin() error {
	d, err := c.open()
	if err != nil {
		return err
	}
	defer d.Close()
	_, err = d.SendCommand("show privilege")
	return err
}

// save は今の設定を保存する。IOS は保存できたときだけ [OK] を表示する。保存してよいこと
// (checkHalfMade) は呼び出し元が確かめておく。保存できたら、途中の ACL はもう無い。
func (c *Client) save(d session) error {
	resp, err := d.SendCommand("write memory")
	if err != nil {
		return fmt.Errorf("write memory: %w", err)
	}
	if !strings.Contains(resp.Result, "[OK]") {
		return fmt.Errorf("write memory did not answer [OK]: %q", resp.Result)
	}
	clear(c.halfMade)
	return nil
}

// ヘルパー: ポート名変換
func (c *Client) portNameToNum(s string) (int, bool) {
	if num, err := strconv.Atoi(s); err == nil {
		return num, true
	}
	switch s {
	case "www":
		return 80, true
	case "https", "443":
		return 443, true
	case "ssh":
		return 22, true
	case "telnet":
		return 23, true
	// 必要に応じて追加
	default:
		return 0, false
	}
}
