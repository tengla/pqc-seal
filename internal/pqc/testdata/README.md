# Test fixtures

**These keys are public. Never use them for anything but the tests.**

Keys as OpenSSL writes them, and files encrypted to them, to check the Go
code against something it did not make itself and to pin the file format.
The other tests generate their own keys.

| File                                 | What                                                    |
| ------------------------------------ | ------------------------------------------------------- |
| `mlkem768-*.pem`                     | An ML-KEM-768 key pair                                  |
| `mlkem768-private-seed-only.pem`     | The same private key, stored as its seed only           |
| `mlkem768-private-expanded-only.pem` | The same, stored without its seed, which is not supported |
| `mlkem1024-*.pem`                    | An ML-KEM-1024 key pair                                 |
| `hybrid-*.pem`                       | An ML-KEM-768 key followed by an X25519 key             |
| `signing-*.pem`                      | An ML-DSA-65 key pair                                   |
| `mlkem768.pqc`, `mlkem1024.pqc`, `hybrid.pqc` | `attack at dawn\n`, encrypted to each key      |
| `hybrid-signed.pqc`                  | The same, signed with the signing key                   |

`generate.sh` makes all of them anew, with OpenSSL 3.5 or later and the
`encrypt` command. The `.pqc` files were made by this project's own code, so
they show that the format has not changed, not that it is right.
