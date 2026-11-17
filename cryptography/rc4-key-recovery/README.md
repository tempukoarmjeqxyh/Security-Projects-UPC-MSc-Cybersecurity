# RC4 key recovery

Course: Data Protection

**Task:** Recover the secret 13-byte key used with RC4, given only captured ciphertexts and their IVs.

**What I did:** First I worked through the key scheduling by hand to show why IVs of the form `(i+3, FF, x)` leak information about key byte `i`. Then I wrote a script that goes through the captures one key byte at a time, makes a guess from every ciphertext, and keeps the most frequent value. My first version repeated the same code for every file. The final one uses a single `recover()` function with the offset computed as `n(n+1)/2`.

**Result:** Recovered the full key: `44B44A85FA1F26DC60FA6ABE56`.

- `calculate_m0.py` finds the first plaintext byte
- `rc4_key_recovery.py` recovers the key

The ciphertext dataset was provided by the course and isn't included.

[Full report (PDF)](report.pdf)
