m0 = 194 # Calculated from previous py file

def recover(file_name,d_i,previous_bytes):
    #recover one key byte from each of the files
    known_bytes = sum(previous_bytes) % 256 #k[0]+ ... k[i-1]
    guesses = []
    with open(file_name) as f:
        for line in f:
            parts = line.split() #split the lines into two ints
            x = int(parts[0][-2:],16) # take the last 2 hexa values from the first index
            c0 = int(parts[1],16) # take the last hexa values from the second index
            guesses.append(((c0^m0) -x -d_i - known_bytes) % 256) #append the math formular to the list
    best_guess = max(set(guesses),key=guesses.count) #Gives the most frequent value
    frequent_of_guess = guesses.count(best_guess)#Counts the frequency of the most frequent value
    return best_guess,frequent_of_guess #Return both - to display in print statement

key = []
for i in range(13): # 14 files - the m0 file = 13 files(0-12 files)
    z = i + 3 #Maps the loop to the i value, e.g i = 0, z = i +3 = 3(Bytes_03ffxx.dat)
    #if i = 1, z = i + 3 = 4 (bytes_04ffxx.dat) and so on..

    d_i = ((i+3) * (i+4) // 2) % 256 # this computes every d value from each file. It also needs to be an integer and not a float, that is why we use //
    
    file_name = "bytes_%02xFFxx.dat" % z # %02 converts it into uppercase hexa, so i can loop through it
    k_i,freq = recover(file_name,d_i,key) # call the recover function with the variables 
    key.append(k_i) #append the key
    print("guessed k[%d] = 0x%02X (with freq. of %d)" % (i,k_i,freq)) #Print out the gussed k[i] along with their value
print("key = " + "".join("%02X" % b for b in key))
print("The message guessed is: " +str(m0))
