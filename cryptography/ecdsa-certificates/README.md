# ECDSA certificates, CRLs and signature verification

Course: Data Protection

**Task:** Make an ECDSA key pair on the NIST curve P-256, get it certified by the course CA, and then use the root CA certificate and the CRLs to find out which of three signed documents can be trusted. The report itself is signed with my own key.

**What I did:** I made the key pair and a CSR with `openssl`, sent the CSR to the CA, and checked the certificate I got back against the root CA and the newest CRL. Then I checked each signed set in the order root CA → CRL → certificate → signature:

| Set | Signer | Problem | Result |
|---|---|---|---|
| 1 | Albert Einstein | none | Valid |
| 2 | Sir Isaac Newton | self-signed and expired certificate, not issued by the CA | Not valid (impersonation) |
| 3 | Niels Bohr | certificate revoked for key compromise, and the CRL that came with it was forged | Not valid (revoked) |

All three signatures were mathematically correct, but only one of them was valid. A signature only means something if the certificate chains to a trusted CA and is not revoked.

The signature on the report can be checked with my certificate:

```
openssl pkeyutl -certin -inkey 110_cert.pem -verify -rawin -in report.pdf -sigfile report.sig
openssl verify -CAfile rootCAcert.pem -CRLfile crl_002.pem -crl_check 110_cert.pem
```

Files: `110_cert.pem` (my certificate), `myECpubkey.pem` (my public key), `rootCAcert.pem` and `crl_002.pem` (from the course CA), `report.sig` (my signature on the report). The private key is not included.

[Full report (PDF)](report.pdf)
