#!/usr/bin/env python3
"""Exercise organization routes using disposable users on the local test stack.

Creates two accounts and an organization containing synthetic key and cipher
values. The organization is deleted in a finally block; the accounts remain.
This tests backend workflows and authorization, not client encryption or UI.
Set VW_TEST_BASE for a different local stack. SMTP-enabled stacks also need
VW_TEST_MAIL_DIR pointing to their captured test emails.
"""
import base64, hashlib, json, os, re, ssl, subprocess, time, urllib.error, urllib.parse, urllib.request, uuid
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
from pathlib import Path

ROOT=Path(__file__).resolve().parent.parent
base=os.environ.get('VW_TEST_BASE','https://localhost:8443'); ctx=ssl._create_unverified_context()  # Local self-signed certificate.
password='WafTest1234!'
def account(label):
    email=f'lowaaf-org-{label}-{uuid.uuid4().hex}@example.test'
    env=os.environ.copy(); env.update(BW_EMAIL=email, BW_PASSWORD=password, BW_TOLERATE_EXISTING='1', BW_SERVER=base)
    token=subprocess.run(['node',str(ROOT/'docker/vaultwarden/register.js')],env=env,check=True,text=True,stdout=subprocess.PIPE).stdout.strip()
    return email,token
def request(token,method,path,body=None):
    data=json.dumps(body).encode() if body is not None else None
    req=urllib.request.Request(base+path,method=method,data=data,headers={
      'Authorization':'Bearer '+token,'Content-Type':'application/json','User-Agent':'Bitwarden_CLI/2026.5.0 (linux)'})
    try:
        with urllib.request.urlopen(req,context=ctx) as r:
            raw=r.read();return r.status,json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raw=e.read().decode();waf=e.headers.get('X-WAF')
        raise RuntimeError(f'{method} {path} HTTP {e.code} WAF={waf}: {raw[:220]}') from e
def call(token,method,path,body=None):
    status,obj=request(token,method,path,body)
    assert status in (200,204), (method,path,status)
    return obj

def invitation_token(email, orgid, memberid):
    """Read the invite for this disposable account from the local SMTP sink."""
    maildir=os.environ.get('VW_TEST_MAIL_DIR')
    if not maildir:
        raise RuntimeError('SMTP-enabled invitations require VW_TEST_MAIL_DIR pointing to the local capture directory')
    deadline=time.monotonic()+15
    while time.monotonic()<deadline:
        for path in Path(maildir).glob('*.eml'):
            message=BytesParser(policy=policy.default).parsebytes(path.read_bytes())
            recipients=[value.lower() for _,value in getaddresses(message.get_all('to', []))]
            if email.lower() not in recipients:
                continue
            part=message.get_body(preferencelist=('plain',))
            if not part:
                continue
            for url in re.findall(r'https?://[^\s<>]+',part.get_content()):
                fragment=urllib.parse.urlsplit(url).fragment
                if '?' not in fragment:
                    continue
                query=urllib.parse.parse_qs(fragment.split('?',1)[1])
                if query.get('organizationId')==[orgid] and query.get('organizationUserId')==[memberid] and query.get('token'):
                    return query['token'][0]
        time.sleep(0.2)
    raise RuntimeError('Invitation for the disposable member was not captured')

owner_email,owner=account('owner');member_email,member=account('member')
orgid=None
try:
    o=call(owner,'POST','/api/organizations',{'name':'LOWAAF test org','billingEmail':owner_email,
       'collectionName':'test-collection','key':'test-key','planType':0,
       'keys':{'encryptedPrivateKey':'test-private','publicKey':'test-public'}})
    orgid=o['id']; baseorg='/api/organizations/'+orgid
    print('created disposable organization',flush=True)
    call(owner,'POST',baseorg+'/users/invite',{'emails':[member_email],'groups':[],'type':2,'collections':[]})
    members=call(owner,'GET',baseorg+'/users')['data']
    membership=next(m for m in members if m.get('email')==member_email)
    mid=membership['id']
    if membership['status']==0:  # SMTP-enabled servers require explicit acceptance.
        call(member,'POST',baseorg+'/users/'+mid+'/accept',{'token':invitation_token(member_email,orgid,mid)})
    call(owner,'POST',baseorg+'/users/'+mid+'/confirm',{'key':'test-member-key'})
    assert call(member,'GET','/api/ciphers/organization-details/assigned?organizationId='+orgid)['object']=='list'
    print('invited and confirmed member',flush=True)
    encrypted_name=call(owner,'GET','/api/accounts/keys')['key']
    call(owner,'PUT',baseorg+'/users/'+mid+'/revoke')
    call(owner,'PUT',baseorg+'/users/'+mid+'/restore/vnext',{'defaultUserCollectionName':encrypted_name})
    call(owner,'PUT',baseorg+'/users/'+mid+'/revoke')
    call(owner,'PUT',baseorg+'/users/restore',{'ids':[mid]})
    print('single and bulk restore completed',flush=True)
    collections=call(owner,'GET',baseorg+'/collections')['data']; c1=collections[0]['id']
    c2=call(owner,'POST',baseorg+'/collections',{'name':'test-collection-2','users':[],'groups':[]})['id']
    cipher=call(owner,'POST','/api/ciphers/create',{'cipher':{'type':1,'name':'test-item','login':{},'organizationId':orgid},'collectionIds':[c1]})
    cid=cipher['id']; print('created organization item',flush=True)
    try:
        call(owner,'GET','/api/ciphers/'+cid+'/attachment/abc123/admin')
        raise AssertionError('nonexistent attachment unexpectedly returned')
    except RuntimeError as exc:
        assert ('HTTP 400' in str(exc) or 'HTTP 404' in str(exc)) and 'WAF=None' in str(exc), str(exc)
    for suffix in ('shared-folders','shared-folders_v2','shared-folders-admin'):
        call(owner,'PUT','/api/ciphers/'+cid+'/'+suffix,{'sharedFolderIds':[c1,c2]})
        assert set(call(owner,'GET','/api/ciphers/'+cid+'/details')['collectionIds'])=={c1,c2}
    call(owner,'POST','/api/ciphers/bulk-shared-folders',{'organizationId':orgid,'cipherIds':[cid], 'sharedFolderIds':[c2],'removeSharedFolders':True})
    assert set(call(owner,'GET','/api/ciphers/'+cid+'/details')['collectionIds'])=={c1}
    print('shared-folder operations completed',flush=True)
    call(owner,'GET',baseorg+'/private-key')
    assert call(owner,'GET',baseorg+'/users/keys/pending-v2-upgrades')['data']==[]
    call(owner,'POST',baseorg+'/users/keys/v2-upgrades',{'upgrades':[{'organizationUserId':mid,'userKeyId':'a'*32,'accountRecoveryKey':None}]})
    try:
        call(member,'GET',baseorg+'/private-key')
        raise AssertionError('member unexpectedly received organization private key')
    except RuntimeError as exc:
        assert ('HTTP 403' in str(exc) or 'HTTP 404' in str(exc)) and 'WAF=None' in str(exc), str(exc)
    call(owner,'POST',baseorg+'/keys/organization-key-id',{'organizationKeyId':'a'*32})
    print('organization key retrieval and ID completed',flush=True)
    call(owner,'PUT',baseorg+'/policies/5',{'policy':{'enabled':True,'data':{}}})
    call(member,'PUT',baseorg+'/users/revoke-self')
    members=call(owner,'GET',baseorg+'/users')['data']
    assert next(m['status'] for m in members if m['id']==mid)<0
    call(owner,'PUT',baseorg+'/users/'+mid+'/restore/vnext',{'defaultUserCollectionName':encrypted_name})
    members=call(owner,'GET',baseorg+'/users')['data']
    assert next(m['status'] for m in members if m['id']==mid)==2
    print('self revoke and restore completed',flush=True)
finally:
    if orgid:
        master=hashlib.pbkdf2_hmac('sha256',password.encode(),owner_email.encode(),600000,32)
        hashval=base64.b64encode(hashlib.pbkdf2_hmac('sha256',master,password.encode(),1,32)).decode()
        try:
            call(owner,'DELETE','/api/organizations/'+orgid,{'masterPasswordHash':hashval})
            print('deleted disposable organization',flush=True)
        except Exception as exc:
            print('organization cleanup failed:',str(exc),flush=True)
            raise
