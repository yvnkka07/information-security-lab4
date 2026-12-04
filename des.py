"""Навчальна реалізація DES. Нумерація бітів у таблицях починається з 1."""
IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7]
FP = [IP.index(i)+1 for i in range(1,65)]
PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4]
PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32]
E = [32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1]
P = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25]
SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]
S = [
' E4D12FB83A6C5907 0F74E2D1A6CB9538 41E8D62BFC973A50 FC8249175B3EA06D',
' F18E6B34972DC05A 3D47F28EC01A69B5 0E7BA4D158C6932F D8A13F42B67C05E9',
' A09E63F51DC7B428 D709346A285ECBF1 D6498F30B12C5AE7 1AD069874FE3B52C',
' 7DE3069A1285BC4F D8B56F03472C1AE9 A690CB7DF13E5284 3F06A1D8945BC72E',
' 2C417AB6853FD0E9 EB2C47D150FA3986 421BAD78F9C5630E B8C71E2D6F09A453',
' C1AF92680D34E75B AF427C9561DE0B38 9EF528C3704A1DB6 432C95FABE17608D',
' 4B2EF08D3C975A61 D0B7491AE35C2F86 14BDC37EAF680592 6BD814A7950FE23C',
' D2846FB1A93E50C7 1FD8A374C56B0E92 7B419CE206ADF358 21E74A8DFC90356B']
S = [[int(c,16) for c in row.replace(' ','')] for row in S]

def permute(value, width, table):
    result = 0
    for pos in table:
        result = (result << 1) | ((value >> (width-pos)) & 1)
    return result

def round_keys(key):
    value = permute(int.from_bytes(key,'big'),64,PC1)
    c,d = value >> 28, value & 0xfffffff
    keys = []
    for shift in SHIFTS:
        c = ((c << shift) | (c >> (28-shift))) & 0xfffffff
        d = ((d << shift) | (d >> (28-shift))) & 0xfffffff
        keys.append(permute((c<<28)|d,56,PC2))
    return keys

def feistel(right, key):
    value = permute(right,32,E) ^ key
    result = 0
    for i,box in enumerate(S):
        chunk = (value >> (42-6*i)) & 63
        row = ((chunk & 32)>>4) | (chunk & 1)
        col = (chunk >> 1) & 15
        result = (result<<4) | box[row*16+col]
    return permute(result,32,P)

def block(data, keys, trace=False):
    if len(data)!=8: raise ValueError('DES block must be 8 bytes')
    value = permute(int.from_bytes(data,'big'),64,IP)
    l,r = value>>32,value & 0xffffffff
    if trace: print(f'00              {l:08X} {r:08X}')
    for i,key in enumerate(keys,1):
        l,r = r,l ^ feistel(r,key)
        if trace: print(f'{i:02} {key:012X} {l:08X} {r:08X}')
    return permute((r<<32)|l,64,FP).to_bytes(8,'big')
