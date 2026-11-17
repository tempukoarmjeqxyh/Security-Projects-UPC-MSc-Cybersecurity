# Merkle hash tree

Course: Data Protection

**Task:** Build a Merkle tree over a set of documents, prove that a document is in the set at a given position, and add new documents without rebuilding everything.

**What I did:** I wrote a small set of scripts around one helper module (SHA-1 through `hashlib`). The owner builds the tree and creates proofs. The verifier only needs the public root, the document and the proof. I tested it with the wrong document and with the wrong position, and both are rejected.

```
python make_docs.py 12
python build_merkletree.py 12
python proof_of_membership.py 5 proof5.txt
python verify_proof.py public.txt docs/doc5.dat 5 proof5.txt
python add_document.py newfile.dat
```

[Full report (PDF)](report.pdf)
