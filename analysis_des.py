from collections import Counter
from main import *
from tests import A,P,K,IV

def flip(data,i):
    return (int.from_bytes(data,'big')^(1<<i)).to_bytes(len(data),'big')

def distance(a,b):
    return sum((x^y).bit_count() for x,y in zip(a,b))

def run():
    base=block(P,round_keys(A))
    text=[distance(base,block(flip(P,i),round_keys(A))) for i in range(64)]
    key=[distance(base,block(P,round_keys(flip(A,i)))) for i in range(64)]
    for name,values in [('Text',text),('Key (all 64 bits)',key),('Key (56 effective bits)',[key[i] for i in range(64) if i%8])]:
        print(name,'mean',sum(values)/len(values),'histogram',sorted(Counter(values).items()))
    data=b'ABCDEFGH12345678abcdefgh87654321'
    cipher=cbc_encrypt(pad(data),K,IV)
    damaged=bytearray(cipher); damaged[8]^=1
    recovered=cbc_decrypt(damaged,K,IV)
    for i in range(0,len(recovered),8):
        original=pad(data)[i:i+8]; actual=recovered[i:i+8]
        print('Block',i//8+1,original.hex(),actual.hex(),'changed bits',distance(original,actual))
    # Generate reproducible histograms without changing the DES implementation.
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    for name, values, filename in [('Plaintext bit flips', text, 'avalanche_text.png'),
                                    ('Key bit flips (including parity)', key, 'avalanche_key.png')]:
        fig, ax = plt.subplots(figsize=(8, 4))
        ax.hist(values, bins=[i-0.5 for i in range(66)], edgecolor='black')
        ax.set(xlabel='Changed ciphertext bits', ylabel='Frequency', title=name, xlim=(-1,65))
        fig.tight_layout()
        fig.savefig(Path(__file__).with_name(filename), dpi=150)
        plt.close(fig)
    return text,key

if __name__=='__main__': run()
