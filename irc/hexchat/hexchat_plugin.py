import time
import hashlib
import binascii
import hexchat

__module_name__ = 'Warframe IRC Auth'

psk = b'\x86`v\x15\xed\xca=\xfcgh\x07\x0bq\xe4\x14\x06\xfd\\a\x95\xf9\x0f\xdd\xb8\xff?\x1b/J\xb3)\xaf\x89\x1aG\xd6\xb8\xa3\xdaY\x07`\x92w\xb8\x9c\xfa\xe7\x8c\xd9\x97^s\x87[8\x95t\xb6\xe0\xbd\x85\x97Hz\x9b+&%=h\x1d&\x1b"\xe8\xf7\x12?\xc8\xcdXs\x0fb\xf8Ig\xb1\x8b\x8b\xf9%\x9e\x00Z<"\xb3\xe8ty\x0f}\xf8>h8\xe9\x7fI\xfc+\xa1 \xf4\xc6\xf6\xe1- &\xf4@\xcf\xb1V\xf9d\xab\x84C\x85\xb8t!\x84G\xbc\x00\x8d\x0c\x90\x0e\x07\xde\xb5\xd2\x83J`\xb6\xc5\xd4u\x08\x8c\xa6b5\xbfs-\xd7_h\xe4,%\x0e\xe8\xe3\xa7\x16\x84\x9d6\xcaVA\xe3\x07\x9a\xc6\x15\x87@\xda2\x9f\xe0\xd6\xcaJM\xb1\xac%Q8\x0b\xa0\x8e\x8e=\x85\x12=\x80\xaa\xc3\xdb\x108\xec\xf0\x99I\x9c\xf6\x18\x18a\xff8\xb5\nx;l\xc5\xf8\xbbd\'\x03\x1a-*\xf3"\x18\xdd\xac\x9b\x11H\x97pT\xe0\xb0\x9e\x13\x81\x13p\xdf\xf8\xa1~\xd7*2\x8b\x94\xc7rNE\xfa\xc3M\x9b\xe6g\xf8\xc0]\x91\xcai\xcdu\xa3VK\xbe\r`\xd9\x08\n\xf3\x88\x96\'\xff3\xf0\xab\xeb\xda\xe6\xa5\x15\x92\xfc\xff\xc0\'\xa5n\x84e\xe6\r\xb5\xd4\x03\\\xca\xe3\xc8\x19\x9b\x1d3\x0f"\xf5\xbfJ\xb9\x11\xa9\xc2\xfc\x1d\xa8m\xc3X\xe75\xd6\x9a\xfbEneI\xe1\x10})\x0b\xed\xf0\x16\x16\x8fg\xe5\x05g\xe4\xb7\xb2d\x10\xe5a)n\x87\x8c\x16p\x98\xb8\x99\xc1\xf1\xd2\xb7\x88?\xe0\xc7\xc6\xf0\xe4\xa2\x02\xd2\xfa\x81\xab\x87u\xdaX\x82\xdf\x0bi\x81\xf6 dIW\xa3b\xac\x9a\xd7\xbd\x14\xc0\xdc\x8f|u\x8bO\xc9\x0e0\xd7\xd1\x80\x0e\xe3\xb9P\xd4o-\x88\xe3B1\x17\xd8\xb3\xdeX\xef\xa9bsO\xbc\xba\x99\x9eJ\xa1g\x04\x18\xb0;O\xe4U\x00e\xda\xabl\x9d\xb5Lr\x02\xa4\x9e^\x87K[\xe9\xe6\x11\x16r\x00)\x04\xf1\xe3\x1d\xaf\x83\xd3m\xd3\x9f\xd1j\xba^m,G\xe5\x16\x1e\x8e\xb2\xa3n\x8c\xb4\xcd\xe7\xce\xf8\x99\xbc=\xdb\xf9\x9eO(\xd5\r\xf8\xc1\xa7\xb4\x9520\xfb\x14p\xf0:\x87\x90\x065\xa6\x89\xe2\xe9<x_\xf0\xeb\x17\xbc\x98\xd0p{\x89\x7f^\xc7\xf4\'L\xaf\xc3g\x19\x1d>q\xe5Bt\xd0\xc3\x98\xc5\xba\x11\xe7\x16\x9f\xdd\xff\xfc\xc9\x93\x95\xf9]R\xcb\xdb\xec&\x1f\x87\xdbi\xba\xaf\xc6\xd6\x9e\xd3E\xe0hbY6O\x05\x94(\x1e=\x13<%\xd4\x91\xde\x01\r\xa0\xcd\xed\xf8k\xeda%M7\xc6\xd3\x1e\x02\xd1\x87\xca/u477(e\xad\x0e\xb9\xac\xa8%\xf5S\x02e\xe1\xecZ\xb6%\x8c?\x15M*\x92n\xe5\x12M\x97{b\r\x0e,\xb9\xec\x1d\x97\xb5\xe8\xb0\x83\xd2\xbf\xa1\x86\xfa1\xda\x9c\x05\xb4-\x02\x1bs\x10q\x1d\xc7\xdf\xa0n\xf3\xf3\x88\x06\xeaq\xb7K\x88\xa9\xc7\xf2'


def de_encode(out_length, in_length, input_buf, lowercase=False):
    """
    This just encodes as hex... wow.
    """
    out_buf = bytearray(out_length)

    pref = ord('7')
    if lowercase:
        pref = ord('W')
    
    i4 = 0
    idx = 0
    while idx < in_length:
        unk5 = i4 + 2
        if out_length <= unk5:
            break
        
        tmp = input_buf[idx]
        idx += 1
        unk3 = (pref + (tmp >> 4)) & 0xff
        if tmp < 0xa0:
            unk3 = tmp >> 4 | 0x30
        tmp = tmp & 0xf
        
        out_buf[i4] = unk3
        unk3 = (pref + tmp) & 0xff
        if tmp < 10:
            unk3 = tmp | 0x30
        
        out_buf[i4 | 1] = unk3
        i4 = unk5
    
    return out_buf


def irc_password(ts, auth_code, nonce):
    psk_len = len(psk)
    ts_mod = ts % psk_len
    ac_mod = auth_code % psk_len
    
    md5_inps = [
        psk,
        psk[ac_mod:],
        nonce.encode('ascii'),
        psk,
        psk[ts_mod:]
    ]
    md5_inps_lengths = [
        ac_mod,
        psk_len - ac_mod,
        len(nonce),
        ts_mod,
        psk_len - ts_mod
    ]
    
    md5s = [hashlib.md5(), hashlib.md5()]
    
    for i in range(17):
        idx = i % 5
        md5_inp_len = md5_inps_lengths[idx]
        md5_inp = md5_inps[idx][:md5_inp_len]
        # print(md5_inp_len, md5_inp)
        md5s[i & 1].update(md5_inp)
    
    # digest and XOR
    res = [h.digest() for h in md5s]
    xord = bytes(a ^ b for a, b in zip(*res))
    
    # isn't this just converting endianess?
    uint_max = 2**32-1
    ts_le = (ts << 0x18) & uint_max | ((ts >> 8 & 0xff) << 0x10) & uint_max | ((ts >> 0x10 & 0xff) << 8) & uint_max | ts >> 0x18
    
    buf = ts_le.to_bytes(0x4, 'little') + xord
    res = binascii.hexlify(buf).decode('ascii')
    check = de_encode(41, 0x14, buf, True)[:-1].decode('ascii')
    
    if res != check:
        print('Encoding difference:', res, '!=', check)
        return check
    
    return res

def create_auth_message(word, word_eol, userdata):
    if word[3] != ':Auth':
        return None
    
    # todo implement app based auth
    nick = ''
    user_id = ''
    nonce = 'accountId=&nonce='
    
    auth_code = word[4].partition(':')[0]
    ts = int(time.time())
    auth_code = int(auth_code, 16)
    res_str = irc_password(ts  & 0x7fffffff, auth_code & 0x7fffffff, nonce)
    hexchat.prnt('Computed auth code: ' + res_str)
    hexchat.command('RAW NICK {}'.format(nick))
    hexchat.command('RAW USER  {} 0 * {}'.format(user_id, res_str))
    return None

def user_hook(word, word_eol, userdata):
    return hexchat.EAT_HEXCHAT

# Doesn't work, the login is hardcoded
# hexchat.hook_command('USER', user_hook, priority=hexchat.PRI_HIGHEST)
hexchat.hook_server("NOTICE", create_auth_message, priority=hexchat.PRI_HIGHEST)
print('Hooked commands.')
