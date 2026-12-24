# Root CA rollover

The control plane (CP) runs a single self-signed root CA (`ca.CA`). Every client
(dataplane agents, CLI, nodewatch, metricsgw) checks the CP against it, and the CP
checks every client certificate against it. When it expires, every handshake and
every certificate renewal fails, because `x509.Verify` checks the validity of each
certificate in the chain, the root included.

This document is the plan for replacing the root CA without re-enrolling the fleet.
It is done in stages. Stage 0 is implemented; the later stages are a design only.

## How the handshake uses the CA today

- **CP → client.** The CP answers a handshake with its own certificate, the CP leaf
  (`HandshakeResponse.x509`), and a signature over the session transcript and the
  app name made with the CP leaf's key. Outside bootstrap, the CA key does not sign
  transcripts; see
  [The control plane's own certificate](#the-control-planes-own-certificate). The
  client accepts the CP leaf only when it chains to its trust anchors with
  ExtKeyUsage serverAuth, is not a CA, and has CommonName `kscale control plane`
  (`ca.ControlPlaneCommonName`). A node's certificate fails both checks. The client
  also accepts one of its own trust anchors, byte for byte, signing with the CA key.
  A CP built before the CP leaf answers that way.
- **Client → CP.** The client sends its leaf certificate and a transcript
  signature. The CP verifies the leaf against its CA (`CA.VerifyCertificate`) and
  checks that it is the certificate its storage holds for that name (serial and hash),
  or the one that name last renewed with, until the new one is presented. A CP rolled
  back to a binary that compared the serial only cannot read what this one stored about
  a renewal that was not completed: a node that had not saved its new certificate by
  then is refused and has to enroll again. Nodes with their current certificate are not
  affected.
- **Renewal** (`update_cert`). After the handshake the CP signs a new leaf, and the
  client verifies it against its trust anchors before saving it.
- **Bootstrap.** The client accepts the self-signed certificate the CP presents if
  its public key matches a pin in `<data>/bootstrap.<role>.ca-pin` (`sha256:<hex>`
  of the SubjectPublicKeyInfo, shown by `cli --resource certificate --op ca` as
  `public_key_pin`). With no pin file it accepts that certificate on first use and
  logs WARN, unless the client runs with `--require-ca-pin`. That certificate
  becomes the client's trust anchor (`BootstrapInfo.CACert`). The pin does not
  protect the token: the client sends it in its first message, before the peer
  presents a CA, so a peer that impersonates the CP still receives it and can
  enroll with it at the real CP.

So a client trusts exactly the CA it bootstrapped with, and everything the CP presents
chains to that one CA key. Changing either means every node has to re-enroll with a
new token.

## The control plane's own certificate

The CA key used to sign every handshake transcript. A transcript holds bytes the
client chose: its handshake packet, which carries a connection id and mask seed it
picks, and the app name. So the long-lived key that issues every certificate also
signed data that any peer on the network could partly choose, once per connection.
NIST SP 800-57 Part 1 Rev. 5 §5.2 asks for one key per purpose. The CP now answers
with a key of its own.

- **What it is.** The CA issues the CP leaf with ExtKeyUsage serverAuth only,
  KeyUsage digitalSignature, and CommonName `kscale control plane`. The CA issues node
  certificates with clientAuth only and refuses that CommonName for them, at
  enrollment and at renewal. The CA does not accept the CP leaf as a client
  certificate, because it lacks clientAuth.
- **Where its key lives.** Only in the CP's memory. The CP generates the key at
  every start, before it takes connections, and again at every renewal. A CP that
  cannot issue the CP leaf, for example because it cannot save the CA state, does not
  start. The key is never written to disk. No client pins the CP leaf: a client checks the chain, the
  usage and the name. The serial is saved in the CA state before the certificate is
  used, so it is not handed out again after a restart. The CP leaf has no record in
  the storage, so `certificate list` does not show it. The CP logs its serial,
  `not_after` and `renew_at` when it issues one.
- **Validity.** 30 days, cut to the CA's NotAfter. NotBefore is set a day back: a
  fresh CP leaf comes with every restart, and a client checks it against its own
  clock. The CA certificate the CP used to present was valid for years either
  way. Now a client whose clock is more than a day behind the CP fails after a CP
  restart. A client whose clock is more than about 15 days ahead fails near a
  renewal.
- **Renewal.** The first handshake after half the validity issues a new CP leaf. If
  that fails, for example during a storage migration, the CP keeps answering with the
  current one until it expires. It tries again on a handshake at most every
  5 minutes. The CP also issues a new CP leaf on the first handshake after its clock
  was set back to more than 5 minutes before the current one was issued. A CP that
  started with its clock days ahead has a CP leaf that no client accepts yet, and
  replaces it this way once the clock is corrected. That does not help a CA made while
  the clock was ahead, on a first start: its own NotBefore is only 5 minutes back, so
  no client accepts anything it signed until that time has come.
- **Reserved name.** The CA refuses `kscale control plane` for node certificates at
  enrollment and at renewal. A node that enrolled under that name before this change
  can no longer renew. It has to enroll again under another name.
- **Signature.** Pure Ed25519 over `transcript || app`, as before, so a client built
  before this change still accepts the answer. That client checks the chain with Go's
  default usage, serverAuth, and the signature with the presented certificate. The
  CP leaf's key also signs refusals (next item). Any other message the CP leaf signs
  must use Ed25519ctx (RFC 8032 §5.1) with its own context string, as refusals do.
  Ed25519ctx signatures cannot be taken for pure Ed25519 ones (RFC 8032 §8.3).
- **Refusals.** Before the CP closes a bootstrap, renewal or handshake it refuses, it
  sends a `HandshakeReject`: a reason code and the hash of the connection's transcript,
  signed by the CP leaf. The CA key does not sign it, because a refusal needs no
  credential to provoke. A bootstrap refusal also carries the CA certificate, which the
  client checks against its pins. A client acts on a refusal only when it verifies, so a
  CP that has no CP leaf (its CA has expired) can only send a hint for the log. See
  `ca/reject.go`.
- **Bootstrap is unchanged.** The CP still answers it with the CA certificate,
  `self_signed`, and a CA-key signature over
  `certDER || CN || token || app || transcript`. A bootstrapping client has no
  anchor yet: it takes the presented certificate as its CA after checking its pin.
  Clients built before this change require `self_signed` and store the presented
  certificate as their CA. Reaching that path needs a valid single-use token. The
  signed bytes begin with a whole certificate, so they cannot parse as a
  TBSCertificate.

Not done yet:

- **Old-CP compatibility.** The client's acceptance of a bare trust anchor as the CP
  is for CP binaries from before the CP leaf. Remove it once none is left.
- **Contexts on the transcript signatures.** Moving the CP leaf's transcript
  signature to Ed25519ctx needs a capability that the client announces, because
  older clients verify pure Ed25519. The node side still signs unframed
  concatenations with pure Ed25519, or with ECDSA when its key is P-256
  ([node-key.md](node-key.md)): `transcript || app` in the handshake,
  `concatBootStrap` and `concatUpdateCert`. Those need a context and length
  prefixes, and the same negotiation. ECDSA has no context parameter, so there the
  context has to be in the signed bytes.
- **Splitting the bootstrap response.** The bootstrap response could carry the CA and
  the CP leaf in separate fields. The CA key would then sign only certificates.
- **CP leaf status.** The CP leaf has no metric, and `certificate ca` does not show it.
  There is no way to revoke it. A client does not check revocation of the CP leaf;
  the leaf is short-lived and its key never leaves memory.

## Approach

Options considered:

- **A. Longer CA validity only.** This applies only to CAs created afterwards. It
  gives no way to replace a CA, so a CA that already exists still expires, and a
  leaked CA key cannot be replaced.
- **B. Trust bundle and staged rollover** (chosen). Clients hold several CA
  certificates. The CP creates the next CA, distributes it, switches to signing with
  it, and finally drops the old one. Kubernetes uses the same order for its manual
  CA rotation.
- **C. Intermediate CA under an offline root.** Rotating the intermediate does not
  change the nodes' trust anchor, but the root still expires and still needs B.
- **D. Cross-certificates** (OldWithNew / NewWithOld, RFC 8649 and the root CA key
  update of CMP, RFC 9810). The CP's handshake response carries one certificate and
  no chain, so cross-certificates need the same wire change on both sides as B.
  Clients would still have to install the new root before the old one expires.

B is chosen. A is applied as well: new CAs now get `ca.DefaultCAValidity`
(10 years) instead of 365 days. A long validity does not replace B. With no way to
roll the CA, a one-year expiry only scheduled an outage; it gave no security.

## Stage 0: visibility and client trust bundle (implemented)

- **Expiry is visible.**
  - The CP exports `kscale_ca_not_after_seconds`.
  - `cli --resource certificate --op ca` shows `not_after` and `remaining_days`.
  - The CP logs WARN at startup when the CA has less than 90 days left.
  - A CP whose CA has expired does not start. Loading the CA state then fails with
    `ca.ErrCAExpired` and the expiry date, instead of a missing key pair error.
- **Leaves never outlive the CA.** `IssueCertificate` and `UpdateCertificate`
  clamp NotAfter to the CA's NotAfter, and refuse to issue once the CA has expired.
- **Expired CA key kept on disk.** The periodic GC no longer prunes after the CA
  has expired. The CA key pair is stored with the CA's validity, so pruning would
  revoke its record and remove its file, losing the key for good. This does not
  keep an expired CA usable: on the next start the storage loader hides every
  record past its validity, the CA key pair included. The bytes are still there,
  but reading them needs the storage loaded with a clock set before the expiry.
- **Clients can hold a bundle.**
  - `BootstrapInfo.ExtraCACerts` holds trust anchors besides `CACert`.
  - Handshake and renewal verify against all of them (`BootstrapInfo.TrustAnchors`).
  - Renewal carries them over to the renewed `BootstrapInfo`.
- **Bundle save format.**
  - With extra anchors, the saved file is `bootwire.BootInfoBundle`
    (`ca/bootwire/bootinfo.bgn`), which wraps the unchanged `index.BootInfo`.
  - With no extra anchors, the file is the bare `index.BootInfo` as before, so a
    binary older than this change can still read it.

Nothing fills `ExtraCACerts` yet; stage 2 does.

## Stage 1: create the next CA

- A CP op creates a second self-signed CA with a distinct CommonName, such as
  `kscale Root CA 2`. It is saved as a key pair in the CA storage under the CA's
  manager ID.
- The CP keeps signing with the current CA.
- `CAState` keeps pointing at the current CA. Recording "next" in `CAState` would
  mean changing `ca/storage/index/ca_index.bgn`, whose generated Go no longer
  regenerates cleanly. A reserved key-pair name avoids that format change.
- `CA.VerifyCertificate` starts accepting leaves that chain to either CA. Nothing is
  issued under the next CA yet, so this changes no outcome.

**Mixed versions.** Nothing a client sees has changed: the CP presents a CP leaf
issued by the current CA. An older CP binary ignores the extra key pair.

## Stage 2: distribute the bundle

Wire changes in `protobuf/proto/ca/ca.proto`. Both are new fields, and the generated
decoders skip unknown fields, so either side can be older:

- `Certificate.ca_bundle` (repeated bytes). This is the renewal response; the CP
  puts every CA a client should trust into it.
- `UpdateCertRequest.trusted_ca_sha256` (repeated bytes). The client reports the
  SHA-256 of each anchor it holds. This lets the CP see which nodes have the new CA.

A client that supports the bundle does the following:

- It accepts `ca_bundle` only when the bundle contains the CA that issued the CP
  leaf presented in this handshake. That CP leaf already chained to the client's
  current anchors, and the bundle travels in the session that the CP leaf signed.
  So the bundle is authenticated by the anchor the client already trusts.
- It sets `CACert` to that CA and `ExtraCACerts` to the rest of the bundle, then
  saves.
- The bundle replaces the client's anchors rather than adding to them, so that
  stage 4 can remove one.

Clients renew every 30 minutes, so the whole online fleet holds both CAs after one
renewal interval. The CP lists the CommonNames whose last `trusted_ca_sha256` lacks
the next CA. The operator waits until that list is empty, apart from nodes known to
be offline.

**Mixed versions.**

- An old client ignores `ca_bundle` and keeps trusting only the current CA. The CP
  still presents a CP leaf issued by that CA, so the old client keeps working.
- An old CP sends no bundle, and a new client keeps its anchors.
- **Client binary rolled back.** Once a client has saved a bundle, a client binary
  from before stage 0 cannot read the file. It reads the magic as a key length,
  fails to decode the file, and falls back to bootstrap, which needs a new token.
  Rolling back a client binary is safe only while its saved file holds no extra CA.

## Stage 3: issue under the next CA

**What the CP presents.** The CP chooses the CA per connection, from the issuer of
the client's leaf. It presents a CP leaf issued by that CA in its handshake response,
so the CP holds one CP leaf per CA that still issues. The client verified its leaf
against its own anchors when it received it, so it trusts the CA that issued it.
Every client therefore gets a CP leaf that chains to a CA it trusts, whatever stage
it missed. Today `controlPlaneIdentity` holds one CP leaf, issued by the current CA.
Stage 3 makes it per CA.

**How renewal changes.**

- A client whose `trusted_ca_sha256` includes the next CA gets its new leaf signed
  by the next CA.
- Any other client still gets a leaf signed by the current CA: an older binary, or a
  node that missed stage 2.
- The response carries the bundle, which the client applies before it verifies the
  new leaf.

**Mixed versions.**

- **Client with both CAs.** Its old leaf verifies at the CP, because the CP accepts
  both CAs. The CP presents the CP leaf from the current CA, which the client
  trusts. After the next renewal the client holds a leaf from the next CA, and the
  CP presents the CP leaf from the next CA, which the client also trusts.
- **Client with the current CA only** (an old binary, or offline through stage 2).
  It keeps getting leaves from the current CA, and the CP leaf from the current CA
  in the handshake.
  It works until the current CA expires. Before that it has to be upgraded or
  re-enrolled.
- **CP rolled back to a binary from before stage 1.** That binary verifies only
  against the current CA, so clients holding a leaf from the next CA fail. Rolling
  back the CP binary is safe only up to stage 2.

The CP's `CAState` is switched to point at the next CA at this stage. This is the
existing `ca` field, so the format does not change.

**New enrollments.** From this stage a bootstrap presents the next CA, so a node
that enrolls with a pin needs the next CA's pin. Pin files that were handed out
before the switch should hold both pins: a pin file accepts several.

## Stage 4: retire the old CA

Preconditions:

- No stored certificate was issued by the old CA. Leaves issued under the old CA are
  clamped to its NotAfter, so near its expiry they are short-lived and renewed
  anyway.
- Or the old CA has expired.

Then:

- The CP drops the old CA from the bundle and stops accepting leaves that chain to
  it.
- Clients apply the reduced bundle on their next renewal.
- The old key pair can then be deleted. GC deletes it after its NotAfter in any
  case.

**Mixed versions.**

- Every client that renewed during stage 3 holds the new CA and a leaf from the new
  CA, so it is unaffected.
- A client that was offline through stages 2 to 4 holds only the old CA and fails.
  It has to re-enroll with a token, as every node has to today.

## Limits

- **Expiry before the rollover finishes.** The rollover has to finish before the
  current CA expires. After the CA expires, no client can authenticate the CP, so
  there is no authenticated channel left to deliver a new bundle, and every node has
  to re-enroll. This is why expiry is exported and logged from stage 0 on.
- **CAs created before this change** still have their original 365-day validity.
  Their remaining time is shown by `certificate ca`.
