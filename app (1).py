import streamlit as st
import sqlite3, os, hashlib, hmac, secrets, time, uuid
from pathlib import Path
from argon2 import PasswordHasher
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sklearn.ensemble import IsolationForest
import numpy as np
import pandas as pd
st.set_page_config(page_title='KeyShield',page_icon='🔐',layout='wide')
root=Path('keyshield_data'); root.mkdir(exist_ok=True); vault=root/'vault'; vault.mkdir(exist_ok=True)
master=os.environ.get('KEYSHIELD_MASTER_KEY','')
if not master:
 st.error('Set KEYSHIELD_MASTER_KEY to a persistent 64-character random hex secret before starting.'); st.stop()
try: master=bytes.fromhex(master); assert len(master)==32
except Exception: st.error('Invalid master key'); st.stop()
enc=HKDF(algorithm=hashes.SHA256(),length=32,salt=None,info=b'vault').derive(master)
mac=HKDF(algorithm=hashes.SHA256(),length=32,salt=None,info=b'audit').derive(master)
db=sqlite3.connect(root/'data.db',timeout=15)
db.executescript('''CREATE TABLE IF NOT EXISTS users(email TEXT PRIMARY KEY,pw TEXT,role TEXT); CREATE TABLE IF NOT EXISTS keys(id TEXT,version INTEGER,owner TEXT,algorithm TEXT,purpose TEXT,status TEXT,created REAL,path TEXT,digest TEXT,PRIMARY KEY(id,version)); CREATE TABLE IF NOT EXISTS logs(t REAL,actor TEXT,event TEXT,detail TEXT,tag TEXT);''')
ph=PasswordHasher()
def query(sql,args=()): return db.execute(sql,args).fetchall()
def write(sql,args=()): db.execute(sql,args); db.commit()
def tag(t,a,e,d): return hmac.new(mac,repr((t,a,e,d)).encode(),hashlib.sha256).hexdigest()
def log(a,e,d=''):
 t=time.time(); write('INSERT INTO logs VALUES(?,?,?,?,?)',(t,a,e,d,tag(t,a,e,d)))
def make(alg):
 if alg=='AES-256': return secrets.token_bytes(32)
 k=rsa.generate_private_key(public_exponent=65537,key_size=3072) if alg=='RSA-3072' else ec.generate_private_key(ec.SECP256R1())
 return k.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
def store(i,v,owner,alg,purpose):
 nonce=secrets.token_bytes(12); aad=f'{i}:{v}:{owner}:{alg}'.encode(); blob=nonce+AESGCM(enc).encrypt(nonce,make(alg),aad); p=vault/f'{i}-{v}.bin'; p.write_bytes(blob)
 db.execute('INSERT INTO keys VALUES(?,?,?,?,?,?,?,?,?)',(i,v,owner,alg,purpose,'Active',time.time(),str(p),hashlib.sha256(blob).hexdigest()))
def readkey(row):
 i,v,o,a,_,_,_,p,d=row; b=Path(p).read_bytes()
 if not hmac.compare_digest(hashlib.sha256(b).hexdigest(),d): raise ValueError('Integrity failure')
 return AESGCM(enc).decrypt(b[:12],b[12:],f'{i}:{v}:{o}:{a}'.encode())
st.title('🔐 KeyShield'); st.caption('Intelligent Cryptographic Key Protection and Lifecycle Management')
if not query('SELECT 1 FROM users LIMIT 1'):
 st.subheader('First-time administrator setup'); e=st.text_input('Admin username/email'); p=st.text_input('Create password (12+ characters)',type='password'); setup=st.text_input('Master key for setup authorization',type='password')
 if st.button('Create administrator'):
  if e.strip() and len(p)>=12 and hmac.compare_digest(setup,master.hex()): write('INSERT INTO users VALUES(?,?,?)',(e.strip(),ph.hash(p),'Admin')); st.rerun()
  else: st.error('Check username, password and setup secret')
 st.stop()
if 'user' not in st.session_state:
 e=st.text_input('Username/email'); p=st.text_input('Password',type='password')
 if st.button('Login'):
  r=query('SELECT pw,role FROM users WHERE email=?',(e,)); ok=False
  try: ok=bool(r and ph.verify(r[0][0],p))
  except Exception: pass
  log(e,'Login success' if ok else 'Login failure')
  if ok: st.session_state.user=e; st.rerun()
  else: st.error('Invalid credentials')
 with st.expander('Forgot password?'):
  with st.form('admin_recovery', clear_on_submit=True):
   re=st.text_input('Registered administrator username/email')
   secret=st.text_input('Master key for recovery',type='password')
   newpw=st.text_input('New password (12+ characters)',type='password')
   confirm=st.text_input('Confirm new password',type='password')
   submitted=st.form_submit_button('Reset administrator password')
  if submitted:
   authorized=hmac.compare_digest(secret.encode('utf-8'),master.hex().encode('ascii'))
   if not authorized or len(newpw)<12 or newpw!=confirm:
    st.error('Check master key and matching passwords (12+ characters).')
   else:
    result=db.execute('UPDATE users SET pw=? WHERE email=? AND role=?',(ph.hash(newpw),re.strip(),'Admin'))
    db.commit()
    if result.rowcount==1:
     log(re.strip(),'Administrator password reset')
     st.success('Password reset successful. Log in above with your new password.')
    else: st.error('No administrator account matches that username.')
 st.stop()
u=st.session_state.user; roles=query('SELECT role FROM users WHERE email=?',(u,)); role=roles[0][0]; privileged=role in ('Admin','Security Officer')
if st.sidebar.button('Logout'): del st.session_state.user; st.rerun()
st.sidebar.write(f'{u} | {role}')
page=st.sidebar.radio('Navigation',['Dashboard','1. Authentication & registration','2. Secure key generation','3. AI behaviour analysis','4. Lifecycle management','5. Integrity & audit'])
def rows(): return query('SELECT * FROM keys' + ('' if privileged else ' WHERE owner=?'),() if privileged else (u,))
def events(): return query('SELECT * FROM logs ORDER BY t DESC' if privileged else 'SELECT * FROM logs WHERE actor=? ORDER BY t DESC',() if privileged else (u,))
def table(rs): st.dataframe(pd.DataFrame([r[:7] for r in rs],columns=['Key ID','Version','Owner','Algorithm','Purpose','Status','Created (epoch)']),hide_index=True)
def rotate(r):
 if r[5]!='Active': return
 db.execute('UPDATE keys SET status=? WHERE id=? AND version=?',('Retired',r[0],r[1])); store(r[0],r[1]+1,r[2],r[3],r[4]); db.commit(); log(u,'Rotation',r[0])
# Age policy runs on application requests; no background worker.
if privileged:
 for r in rows():
  if r[5]=='Active' and time.time()-r[6]>30*86400: rotate(r)
if page=='Dashboard':
 @st.fragment(run_every=5)
 def dashboard():
  rs=rows(); ev=events(); c=st.columns(4); c[0].metric('Key versions',len(rs)); c[1].metric('Active keys',sum(r[5]=='Active' for r in rs)); c[2].metric('Revoked',sum(r[5]=='Revoked' for r in rs)); c[3].metric('Security alerts',sum(r[2] in ('Suspicious','Integrity failure','Login failure') for r in ev)); st.bar_chart(pd.Series([sum(r[5]==s for r in rs) for s in ['Active','Retired','Revoked']],index=['Active','Retired','Revoked'])); table(rs)
 dashboard()
elif page.startswith('1.'):
 st.header('User Authentication and Cryptographic Key Registration')
 if role=='Admin':
  e=st.text_input('New username/email'); p=st.text_input('New password',type='password'); rr=st.selectbox('Role',['Normal User','Security Officer','Admin'])
  if st.button('Register user'):
   if not e.strip() or len(p)<12: st.error('Enter username and 12+ character password')
   else:
    try: write('INSERT INTO users VALUES(?,?,?)',(e,ph.hash(p),rr)); log(u,'User registered',e); st.success('Registered')
    except sqlite3.IntegrityError: st.error('User already exists')
 else: st.info('Only administrators can register accounts.')
 table(rows())
elif page.startswith('2.'):
 st.header('Secure Key Generation and Encrypted Key Storage'); alg=st.selectbox('Algorithm',['AES-256','RSA-3072','ECC P-256']); purpose=st.text_input('Purpose')
 if st.button('Generate and register key'):
  i=uuid.uuid4().hex; store(i,1,u,alg,purpose); db.commit(); log(u,'Key generated',i); st.success('Key encrypted and stored: '+i)
 if st.button('Test ECDH + HKDF'):
  a=ec.generate_private_key(ec.SECP256R1()); b=ec.generate_private_key(ec.SECP256R1()); derive=lambda s: HKDF(algorithm=hashes.SHA256(),length=32,salt=None,info=b'demo').derive(s); st.success('Shared secrets match: '+str(derive(a.exchange(ec.ECDH(),b.public_key()))==derive(b.exchange(ec.ECDH(),a.public_key())))); log(u,'ECDH test')
 table(rows())
elif page.startswith('3.'):
 st.header('AI-Assisted Cryptographic Key Usage Behaviour Analysis'); st.caption('Demo model trained on synthetic normal activity; not validated for production.')
 rng=np.random.default_rng(42); train=np.column_stack([rng.poisson(3,500),rng.poisson(.2,500),rng.poisson(2,500)]); model=IsolationForest(random_state=42,contamination=.03).fit(train)
 ev=[r for r in events() if r[0]>time.time()-300]; x=[len(ev),sum(r[2]=='Login failure' for r in ev),sum(r[2] in ('Key generated','Key access') for r in ev)]
 st.write('Observed activity in last five minutes:',x)
 demo=st.checkbox('Simulate suspicious activity'); x=[80,15,40] if demo else x
 if st.button('Analyse activity'):
  suspicious=model.predict([x])[0]==-1; st.metric('Anomaly score',round(float(-model.score_samples([x])[0]),3)); st.warning('Suspicious activity') if suspicious else st.success('Normal activity'); log(u,'Suspicious' if suspicious else 'Normal',f'{"Simulation" if demo else "Observed"}: {x}')
elif page.startswith('4.'):
 st.header('Automated Key Rotation, Revocation and Recovery Management'); rs=rows(); table(rs)
 if privileged and rs:
  r=st.selectbox('Select key version',rs,format_func=lambda r:f'{r[0]} v{r[1]} ({r[5]})'); a,b,c=st.columns(3)
  if a.button('Rotate',disabled=r[5]!='Active'): rotate(r); st.rerun()
  if b.button('Revoke',disabled=r[5]!='Active'): write('UPDATE keys SET status=? WHERE id=? AND version=?',('Revoked',r[0],r[1])); log(u,'Revocation',r[0]); st.rerun()
  if c.button('Verify historical recovery',disabled=r[5]!='Retired'):
   try: readkey(r); log(u,'Recovery verified',r[0]); st.success('Historical key recovered internally; not exported or reactivated.')
   except Exception: st.error('Recovery failed'); log(u,'Integrity failure',r[0])
 else: st.info('Lifecycle changes require an administrator or security officer.')
else:
 st.header('Key Integrity Verification and Security Dashboard')
 if st.button('Verify encrypted key files'):
  for r in rows():
   try: readkey(r); st.success(f'{r[0]} v{r[1]}: integrity verified'); log(u,'Key access',r[0])
   except Exception: st.error(f'{r[0]}: integrity failure'); log(u,'Integrity failure',r[0])
 ev=events(); st.dataframe(pd.DataFrame([(time.strftime('%Y-%m-%d %H:%M:%S',time.localtime(t)),a,e,d,hmac.compare_digest(s,tag(t,a,e,d))) for t,a,e,d,s in ev],columns=['Time','Actor','Event','Details','HMAC valid']),hide_index=True)
