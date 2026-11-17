# MAC forgery: MD5 length extension

Course: Data Protection

**Task:** Recreate a known attack on a badly designed MAC, `MD5(key || message)`.

**What I did:** I wrote a C program that loads a known MD5 digest back into OpenSSL's internal state and keeps hashing from there. This lets you append your own data (`secret data injection 123` by default) and compute a valid MAC for the longer message without ever knowing the key.

```
gcc md5_length_extension_attack.c -o attack -lcrypto
```

[Full report (PDF)](report.pdf)
