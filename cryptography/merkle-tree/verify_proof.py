

import sys
from helper_functions import *

n,depth,root = read_header(sys.argv[1])
doc = sys.argv[2]
k = int(sys.argv[3])

if k >= n:
    print("failed, position ", k, " does not exist")
    sys.exit(1)

#reads the proof into a dictionary
proof = {}

for line in open(sys.argv[4]):
    if line.strip() == "":
        continue #skip empty lines
    i,j,h = line.strip().split(":")
    proof[(int(i),int(j))] = bytes.fromhex(h)


#start from the document and climb up the merkle tree
h = hash_doc(read_file(doc))
index = k

for i in range(depth -1):
    if index % 2 == 0:
        sibling = index +1
    else: sibling = index -1

    if sibling >= count_nodes(n,i):

        h = hash_node(h)
    elif (i,sibling) not in proof:
        print("failed, node", str(i) + "." + str(sibling), "is missing from the proof")
        sys.exit(1)
    elif index % 2 == 0:
        h = hash_node(h,proof[(i,sibling)]) # left child
    else:
        h = hash_node(proof[(i,sibling)],h) # right child

    index = index // 2


if h.hex() == root:
    print("it works! - the document is in the tree at position", k)
else:
    print("failed, the document is not in the tree at position", k)
    sys.exit(1)