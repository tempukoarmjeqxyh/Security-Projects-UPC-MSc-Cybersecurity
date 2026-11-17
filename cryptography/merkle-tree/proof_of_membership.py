import sys
from helper_functions import *

k = int(sys.argv[1])
proof_name = sys.argv[2]
n,depth,root = read_header("tree.txt")

lines = []
index = k
for i in range(depth -1):

    #The sibling is the other child of the same parent +1 left child -1 odd child
    if index % 2 == 0:
        sibling = index +1
    else: sibling = index -1

    #the last node of a level might not have a sibling
    if sibling < count_nodes(n,i):
        lines.append(str(i) + ":" + str(sibling) + ":" + read_file(node_file(i, sibling)).hex())

    #go to the parent
    index = index // 2

#save the proof and also show it on the screen
with open(proof_name, "w") as f:
    for line in lines:
        f.write(line + "\n")
        print(line)