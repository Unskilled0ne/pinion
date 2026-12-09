> **Moved.** This guard is now `pinion` in [appsec-gates](https://github.com/Unskilled0ne/appsec-gates), alongside the other application-security guards and an AST scanner. This repository is archived.

# pinion

**JWT verification done right — verify the signature, pin the algorithm — proven both ways in CI.**

A JWT is only as trustworthy as its verification. Read the claims *without*
checking the signature and an attacker's self-minted `{"role":"admin"}` token is
believed; fail to pin the algorithm and an `alg: none` token sails through.
`pinion` shows three forgeries **being trusted** by the common insecure pattern,
then shows signature verification with a pinned algorithm rejecting all of them
— on every push.

```
read_unverified(alg:none admin token)        ─► trusted as admin   → FORGERY (the risk)
read_unverified(attacker-signed admin token)  ─► trusted as admin   → FORGERY (the risk)
read_unverified(tampered legit token)          ─► trusted as admin   → FORGERY (the risk)
verify_safe(   any of the three forgeries)    ─► InvalidToken       → REJECTED
verify_safe(   the legitimate token)          ─► {sub: alice, role: user}  → ACCEPTED
```

## How it works

[`pinion.py`](pinion.py):

- **`verify_safe(token, public_pem)`** — `jwt.decode(token, public_pem,
  algorithms=["RS256"])`: it checks the RS256 signature against the issuer's
  public key **and** pins the algorithm, so a token signed with the wrong key, a
  tampered token, and an `alg: none` token are all rejected.
- **`read_unverified(token)`** — decodes claims with `verify_signature: False`,
  included only to demonstrate the forgery. Authorizing on its output is the
  classic JWT bug.

The three forged tokens are minted with real keys in the test: an `alg: none`
token, a token signed with an *attacker's* RSA key, and a legit token whose
payload is swapped to `role: admin`.

## Run it

Requires Docker.

```bash
bash tests/run_jwt.sh
```

Expected tail:

```
 pinion jwt verification: 7 passed, 0 failed
```

## Layout

```
pinion.py            verify_safe (verify + pin RS256) + read_unverified (the demo)
tests/test_pinion.py the two-way proof (3 forgeries trusted unverified, then all rejected; legit accepted)
tests/run_jwt.sh     runs it in a pinned Python image
.github/workflows/   CI: the JWT proof + shellcheck
```

## Limits (what this does and does not prove)

- **Always pass an explicit `algorithms=` allowlist.** Never let the token's own
  header choose the algorithm. Pinning to the scheme you actually issue is what
  defeats `alg: none` and RS256→HS256 confusion (modern PyJWT also guards the
  HMAC-with-a-public-key case, but the allowlist is the control you own).
- **Verifying the signature is step one, not the whole job.** Also check `exp`,
  `nbf`, `iss` and `aud`, and the token's intended use; a valid signature on a
  token minted for another audience is still wrong. PyJWT checks `exp` by
  default — pass `audience=`/`issuer=` to check the rest.
- **This uses a static public key** for a self-contained test. In production the
  key usually comes from the issuer's JWKS endpoint and must be fetched over TLS
  and rotated (see the companion `warden` repo for JWKS-based validation).
- **`read_unverified` has one honest use:** peeking at the header's `kid` to pick
  a key *before* verifying. Never trust its claims for authorization.

## License

MIT — see [LICENSE](LICENSE).
