import hashlib
import requests
import json
import webbrowser
import time

from sign_request import sign
from getpass import getpass
from binascii import hexlify, unhexlify

SALT = '3013b3befcd671d4fd5794d72cc1e92bb3770649d38ecaaf99da49cb3b1082a8'
APP_VERSION = '5.3.9.1'
CLIENT_TYPE = 'CAA'


def get_unique_id():
    import math
    from uuid import uuid4
    
    uuid = str(uuid4()).replace('-', '')
    date = int(uuid, 16)
    shave = math.floor(math.log(date) / math.log(10)) -15
    if shave > 0:
        date = math.floor(date / 10**shave)
    
    return date


def main(twofa=False, kick=False, do_logout=True, allow_kick=False, logout=False):
    s = requests.session()
    # s.proxies = dict(http='192.168.178.32:8888', https='192.168.178.32:8888')
    # s.verify = False
    s.headers['Content-Type'] = 'application/octet-stream'
    s.headers['user-agent'] = ''
    
    if logout:
        try:
            user = json.load(open('user.json'))
        except:
            print('No user data to be loaded?')
            return
        
        params = dict(accountId=user['id'], nonce=user['Nonce'], ct=CLIENT_TYPE)
        r = s.post('https://mobile.warframe.com/api/logout.php', params=params, json=dict())
        print('Logout response:', r.text, '(1 means success)')
        return
    
    try:
        creds = json.load(open('credentials.json', 'r'))
    except:
        creds = dict()
    
    uuid = creds.get('uuid')
    if not uuid:
        creds['uuid'] = get_unique_id()
    
    email = creds.get('email')
    if not email:
        email = input('Email: ').strip().lower()
        creds['email'] = email
    else:
        creds['email'] = email.lower()
    
    pwhash = creds.get('pwhash')
    if not pwhash:
        pw = getpass()
        creds['pwhash'] = hashlib.new('whirlpool', pw.encode('utf-8')).hexdigest()
    
    json.dump(creds, open('credentials.json', 'w'), indent=2, sort_keys=True)
    
    cookie = creds.get('cookie')
    if not cookie:
        buf = unhexlify(SALT)
        buf += '{}/{}'.format(creds['email'], creds['pwhash']).encode('utf-8')
        _hash = hashlib.new('whirlpool', buf).hexdigest()
        webbrowser.open('https://mobile.warframe.com/api/mobileCaptcha/mblCaptcha.php?input=' + _hash)
        cookie = input('Value of "wfarggdsh" cookie: ').strip()
        creds['cookie'] = cookie

    json.dump(creds, open('credentials.json', 'w'), indent=2, sort_keys=True)
    
    params = dict(
        email=creds['email'],
        password=creds['pwhash'],
        date=creds['uuid'],
        appVersion=APP_VERSION,
        c=creds['cookie'],
        os='android',
        ClientType=CLIENT_TYPE,
        time=int(time.time()),
    )
    if kick:
        params['kick'] = 1
    
    r = s.post('https://mobile.warframe.com/api/login.php', params=dict(ct=CLIENT_TYPE), json=params)
    
    if r.status_code == 200:
        user_data = r.json()
        cross_save = False
        if user_data.get('CrossSaveAccountId') is not None:
            print('Cross-save account detected, re-authenticating against cross-save servers...')
            cross_save = True
            cs_query = dict(accountId=user_data['id'], nonce=user_data['Nonce'], ct=CLIENT_TYPE, mmf='0')
            r = s.post('https://mobile.warframe.com/api/login.php', params=cs_query, json=params)
            if r.status_code != 200:
                print('Cross-save login failed:', r.status_code, r.content)
                return
            user_data = r.json()

        print('Login success!')
        json.dump(user_data, open('user.json', 'w'), indent=2, sort_keys=True)
        user_id = user_data['id']
        nonce = user_data['Nonce']
        mmf_suffix = '&mmf=0' if cross_save else ''
        
        print('Fetching "Inventory" data...')
        r = s.post(
            'https://mobile.warframe.com/api/inventory.php?accountId={}&nonce={}&ct={}{}'.format(
                user_id, nonce, CLIENT_TYPE, mmf_suffix
            ),
            json=dict(),
        )
        json.dump(r.json(), open('inventory.json', 'w'), indent=2, sort_keys=True)
        
        # Signed request example; getting extractor data
        print('Fetching "Drones" data...')
        ts = int(time.time())
        url_path = 'api/drones.php'
        url_params = '?GetActive=true&signed=true&accountId={}&nonce={}&ct={}{}'.format(
            user_id, nonce, CLIENT_TYPE, mmf_suffix
        )
        body = json.dumps({})
        # Turns out that while "signed" is in the URL parameters for this one, it's not actually signed, thanks DE!
        # signature = sign(ts, url_path, url_params, body)
        # body = signature
        
        r = s.post('https://mobile.warframe.com/{}{}'.format(url_path, url_params), data=body)
        json.dump(r.json(), open('drones.json', 'w'), indent=2, sort_keys=True)
        
        # Log out to prevent warning that a session is still logged in
        # (note: disable this if you wish to use the nonce for IRC login)
        if do_logout:
            logout_params = dict(accountId=user_id, nonce=nonce, ct=CLIENT_TYPE)
            if cross_save:
                logout_params['mmf'] = '0'
            r = s.post('https://mobile.warframe.com/api/logout.php', params=logout_params, json=dict())
            print('Logout response:', r.text, '(1 means success)')
        return
    elif r.status_code == 403:
        print('Whoopsie!')
        print('Response body:\n\n', r.content)
    elif r.status_code == 400 and ('new hardware detected' in r.text or 'new country detected' in r.text):
        if twofa:
            print('Error: too many recursions')
            return            
        _twofa = input('2FA code: ').strip()
        r = s.post('https://mobile.warframe.com/api/authorizeNewHwid.php', json=dict(code=_twofa, email=creds['email']))
        return main(twofa=True, kick=kick, do_logout=do_logout, allow_kick=allow_kick)
    elif r.status_code == 409 and 'nonce still set' in r.text:
        if allow_kick:
            print('Session still active, retrying with kick...')
            return main(kick=True, do_logout=do_logout)
        else:
            print('Session still active, not kicking!')
            return
    else:
        print('Unknown Response status:', r.status_code)
        print('Response body:\n\n', r.content)


if __name__ == '__main__':
    import argparse
    
    parser = argparse.ArgumentParser(description='Login to WF API and do some stuff')
    parser.add_argument('-k', '--allow-kicking', action='store_true', dest='allow_kick',
                        help='Allow kicking a currently active session')
    parser.add_argument('-l', '--logout', action='store_true', dest='logout',
                        help='Load saved user data and attempt log out')
    parser.add_argument('-n', '--no-logout', action='store_true', dest='no_logout',
                        help='Do not log out after fetching data (e.g. for IRC usage)')
    args = parser.parse_args()
    main(allow_kick=args.allow_kick, do_logout=not args.no_logout, logout=args.logout)
