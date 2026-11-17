
#0X0AFF00 0X90

#The first 0X is to say this is hexa for the compiler
#The three bytes - 0A, FF, 00 is the IV
#the ciphertext is 90

# the varying byte is the last in the IV, so 00. This changes everytime - x = 00 

file1 = open("bytes_01FFxx.dat", "r")
lines1 = file1.readlines()
file1.close()

guessses = []



for line in lines1:
    parts = line.split()

    iv = parts[0] #e.g #0X-0AFF00

    ciphertext = parts[1] #e.g 0X90

    cipher_value = int(ciphertext,16) #Convert these into numbers 

    x_string = iv[6:] #Take the last two digits of the IV - e.g grab "00" from "0X01FF00"

    x_value = int(x_string,16) #Convert these into numbers now

    key_stream = (x_value + 2)%256 #The first byte of the keystream is (x+2) % 256

    m0_guesses = cipher_value^key_stream # ^ = XOR - if we to find the m0 we inverse the XOR so c[0] xor keystream

    guessses.append(m0_guesses)

most_frequent_value = max(set(guessses), key=guessses.count)
m_0 = most_frequent_value
print(m_0) #0xc2




   

