

import hashlib 

#Helper functions for the merkle tree implementation

DOC_PREFIX = b"\x35" #Prefix for docs
NODE_PREFIX = b"\xe8" #Prefix for nodes



def hash_doc(data):
    #Hash of a leaf - sha1(0x35 + document)
    return hashlib.sha1(DOC_PREFIX + data).digest()

def hash_node(left,right=b""):
    #Hash of a node - sha1(0xe8 + left + right)
    return hashlib.sha1(NODE_PREFIX + left + right).digest()



def doc_file(j):
    return "docs/doc" + str(j) + ".dat"
 
 
def node_file(i, j):
    return "nodes/node" + str(i) + "." + str(j)
 
 
def read_file(name):
    with open(name, "rb") as f:
        return f.read()
 
 
def write_file(name, data):
    with open(name, "wb") as f:
        f.write(data)

#Count how many nodes there at a level in a tree with n leaves
def count_nodes(n,level):
    for i in range(level):
        n = (n + 1) // 2
    return n

 #get the number of levels, leaves and root included   
def  get_depth(n):
    depth = 1
    while n > 1:
        n = (n + 1) // 2
        depth += 1
    return depth

#Compute node i.j from its two children nodes - the right child is left out if it doesn't exist
def compute_node(n,i,j):
    left = read_file(node_file(i-1,2*j))
    right = b""
    if 2*j+1< count_nodes(n,i-1):
        right = read_file(node_file(i-1,2*j+1))
    write_file(node_file(i,j),hash_node(left,right))


#Write the tree.txt with the public header line and then one line i:j hash per node
def save_tree(n):
    depth = get_depth(n)
    root = read_file(node_file(depth -1,0)).hex()

    header = "MerkleTree:sha1:35:E8:" + str(n) + ":" + str(depth) + ":" + root + "\n"

    with open("tree.txt", "w") as f:
        f.write(header)
        for i in range(depth):
            for j in range (count_nodes(n,i)):
                f.write(str(i) + ":" + str(j) + ":" + read_file(node_file(i,j)).hex() + "\n")

    #public.txt = only the first line (the public information for the verifier)
    with open("public.txt", "w") as f:
        f.write(header)

    print("Root:",root)



#read n, depth and root frmo the first line of the tree.txt file
def read_header(filename):
    with open(filename, "r") as f:
        parts = f.readline().strip().split(":")

    n = int(parts[4])
    depth = int(parts[5])
    root = (parts[6])
    return n,depth,root