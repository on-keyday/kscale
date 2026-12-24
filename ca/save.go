package ca

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/on-keyday/kscale/ca/storage"
	"github.com/on-keyday/objtrsf/objproto"
)

// returns (bootInfo, triedBootstrap, error)
func LoadOrBootstrapAndSave(ctx context.Context, sess objproto.Endpoint, dst objproto.ConnectionID, path string, password string, bootToken []byte, commonName string, app string, pin CAPinPolicy) (*BootstrapInfo, bool, error) {
	tryBootstrap := func(origErr error) (*BootstrapInfo, bool, error) {
		if len(bootToken) == 0 {
			return nil, false, fmt.Errorf("%w: bootstrap token is required to bootstrap new key", origErr)
		}
		// ファイルが存在しない場合はブートストラップを実行
		bootInfo, err := BootstrapProtocol(ctx, dst, sess, "ed25519", commonName, bootToken, app, pin)
		if err != nil {
			return nil, true, errors.Join(origErr, fmt.Errorf("bootstrap failed: %w", err))
		}
		dumped, err := bootInfo.DumpResult()
		if err != nil {
			return nil, true, errors.Join(origErr, err)
		}
		// ブートストラップ情報をファイルに保存
		err = storage.SavePasswordEncryptedDataToFile(path, dumped, password)
		if err != nil {
			return nil, true, errors.Join(origErr, err)
		}
		return bootInfo, true, nil
	}
	data, err := storage.LoadPasswordEncryptedDataFromFile(path, password)
	if err != nil {
		if err := storage.NotThere(path, err); err != nil {
			return nil, false, err
		}
		return tryBootstrap(err)
	}
	// ファイルが存在する場合はブートストラップ情報をロード
	bootInfo, err := LoadCertInfo(data)
	if errors.Is(err, ErrKeyElsewhere) {
		return nil, false, err // not a file to enroll over: the key would leave the TPM's protection
	}
	if err != nil {
		return tryBootstrap(err)
	}
	// check validity
	parsed, err := x509.ParseCertificate(bootInfo.SelfCert)
	if err != nil {
		return tryBootstrap(err)
	}
	now := time.Now()
	if parsed.NotBefore.After(now) {
		return tryBootstrap(fmt.Errorf("loaded certificate is not valid at current time"))
	}
	if parsed.NotAfter.Before(now) {
		// Expired: renew it with itself before falling back to the token. The CA accepts
		// that within its expired-renew window only (renew_expired.go); otherwise the
		// renewal is refused and the token decides, as before.
		expiredErr := fmt.Errorf("loaded certificate expired at %s", parsed.NotAfter.Format(time.RFC3339))
		renewed, err := renewExpiredAndSave(ctx, sess, dst, path, password, commonName, app, bootInfo)
		if err != nil {
			return tryBootstrap(errors.Join(expiredErr, err))
		}
		return renewed, false, nil
	}
	return bootInfo, false, nil
}

// renewExpiredAndSave renews boot with the update_cert protocol over a fresh connection id
// (dst's transport and address) and saves the result to path.
func renewExpiredAndSave(ctx context.Context, sess objproto.Endpoint, dst objproto.ConnectionID, path, password, commonName, app string, boot *BootstrapInfo) (*BootstrapInfo, error) {
	cid, err := objproto.NewRandomConnectionID(dst.Transport, dst.Addr)
	if err != nil {
		return nil, fmt.Errorf("renewal connection id: %w", err)
	}
	renewed, err := UpdateCertProtocol(ctx, sess, cid, commonName, app, boot)
	if err != nil {
		return nil, fmt.Errorf("renew expired certificate: %w", err)
	}
	dumped, err := renewed.DumpResult()
	if err != nil {
		return nil, err
	}
	if err := storage.SavePasswordEncryptedDataToFile(path, dumped, password); err != nil {
		return nil, err
	}
	return renewed, nil
}
