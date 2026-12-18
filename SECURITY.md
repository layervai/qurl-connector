# Security Policy

## Reporting Security Issues

The LayerV team takes security bugs seriously. To report a security issue,
please use the GitHub Security Advisory
["Report a Vulnerability"](https://github.com/layervai/qurl-connector/security/advisories/new) tab.

We will respond within 48 hours with next steps. Report bugs in third-party
dependencies to the maintainer of the dependency.

## Supply Chain Security

- Releases are public Go module source tags. This repository does not publish a
  customer binary or container artifact; users install the `qurl` CLI from its
  own release channel.
- The FRP fork is pinned to a reviewed public source revision and checksum.
- Dependencies are monitored via Dependabot and govulncheck
- CodeQL runs on all PRs and weekly

## Managed tunnel identity

The public production tunnel endpoint is `connect.layerv.ai`. The public test
endpoint is `connect.layerv.xyz`. Each uses a separate public CA certificate
in `pkg/share/trust`. The Connector verifies the assigned DNS name and requires
TLS 1.3 with X25519MLKEM768 and ML-DSA-65. The Connector does not add these
roots to your system or use them for HTTPS origins. Update the Connector
before an issuer change. A managed handshake fails if the server cannot
prove its identity.
