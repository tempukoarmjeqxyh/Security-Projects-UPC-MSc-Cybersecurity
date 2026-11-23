# Hybrid encryption: Hashed ElGamal + AES + HMAC

Course: Data Protection

**Task:** Build a hybrid public-key encryption scheme with the `openssl` command line. A Diffie-Hellman key agreement (Hashed ElGamal, RFC 5114 group 3) gives a shared secret, SHA-256 turns it into two keys, and the message is encrypted with AES-128-CBC and authenticated with HMAC-SHA256.

**What I did:** I first ran every step by hand as two users, Alice (recipient) and Bob (sender), and then put the steps into three bash scripts. The sender makes a new ephemeral key for every message, and everything is packed into one PEM-style file: the ephemeral public key, the IV, the ciphertext and the tag. The recipient checks the tag before decrypting, so a changed ciphertext or a wrong key is rejected. My scripts also decrypt the reference ciphertext from the course correctly, which shows they match the reference implementation.

```
./keygen.sh alice
./encrypt.sh param.pem alice_pubkey.pem msg.txt c.txt
./decrypt.sh alice_pkey.pem c.txt out.txt
```

[Full report (PDF)](report.pdf)
