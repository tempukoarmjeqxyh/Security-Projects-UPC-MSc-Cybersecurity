import os
import sys
 
n = int(sys.argv[1])

os.makedirs("docs", exist_ok=True)

for i in range(n):
    with open("docs/doc" + str(i) + ".dat", "w") as f:
        f.write("This is document number " + str(i) + ".\n")
 