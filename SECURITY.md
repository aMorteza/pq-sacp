# Security

pq-sacp is research code written to measure the cost of post-quantum
migration for an agent-communication protocol. It has not been audited, it
makes no attempt at constant-time behaviour beyond what the underlying
libraries (`cryptography`/OpenSSL and liboqs) provide, and it must not be used
to protect real data.

If you find a flaw in the protocol design ([DESIGN.md](DESIGN.md)) or in the
implementation, please [open an issue](https://github.com/aMorteza/pq-sacp/issues), or contact the author privately through
the email on his GitHub profile if the issue is sensitive.
