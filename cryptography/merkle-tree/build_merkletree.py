

import os
import sys
from helper_functions import *


#Builds the merkle tree for docs/doc0.dat ... docs/doc(n-1).dat)

n = int(sys.argv[1]) #Number of leaves
os.makedirs("nodes", exist_ok=True)

#level 0 - hash every document
for j in range(n):
    write_file(node_file(0, j), hash_doc(read_file(doc_file(j))))


#level 1,2 .. up to the root
for i in range(1, get_depth(n)):
    for j in range(count_nodes(n,i)):
        compute_node(n,i,j)

save_tree(n)
