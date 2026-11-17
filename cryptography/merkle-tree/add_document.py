
#Adds a new document to the tree

import shutil #used for copying and moving
import sys
from helper_functions import *

n,depth,root = read_header("tree.txt")

k = n # the new document gets the next free position
n = n +1 # now there is one more document


#Copy the file into doc/ and hash it as a new leaf

shutil.copy(sys.argv[1], doc_file(k))
write_file(node_file(0,k),hash_doc(read_file(doc_file(k))))

#recompute the nodes above the new leaf, one per level
for i in range(1,get_depth(n)):
    compute_node(n,i,k//2**i)

save_tree(n)