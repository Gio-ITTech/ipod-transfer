"""Simulated iPod: usbmux + lockdown + AFC. usage: ipod.py ROOT [mode]"""
import socketserver,struct,plistlib,ssl,subprocess,os,sys,tempfile,threading,time
R=os.path.abspath(sys.argv[1]); MODE=lambda:open('/tmp/mode').read().strip() if os.path.exists('/tmp/mode') else ''
T='/tmp/mockcert'; os.makedirs(T,exist_ok=True)
if not os.path.exists(T+'/h.pem'):
    for n in 'dh': subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',f'{T}/{n}k.pem','-out',f'{T}/{n}.pem','-days','3650','-subj','/CN=mock'],check=True,capture_output=True)
rd=lambda p:open(p,'rb').read()
PAIR=dict(HostID='HOST-1',SystemBUID='BUID-1',HostCertificate=rd(T+'/h.pem'),HostPrivateKey=rd(T+'/hk.pem'),RootCertificate=rd(T+'/h.pem'),RootPrivateKey=rd(T+'/hk.pem'),DeviceCertificate=rd(T+'/d.pem'),WiFiMACAddress='aa:bb:cc:dd:ee:ff')
class TL:
    def __init__(self,s,v,ciph):
        from tlslite.api import TLSConnection,HandshakeSettings,X509CertChain,X509,parsePEMKey
        hd=s.recv(5,2)
        while True:  # an old iPod: hang up on anything but a plain old hello
            b=s.recv(4096,2)
            if len(b)>=5+int.from_bytes(b[3:5],'big'): break
        body=b[9:]; sid=body[34]; cl=int.from_bytes(body[35+sid:37+sid],'big'); end=37+sid+cl+1+body[37+sid+cl]
        if int.from_bytes(body[:2],'big')>v or len(b)-9>end: open('/tmp/hung','a').write('x'); s.close(); raise EOFError
        x=X509(); x.parse(open(T+'/d.pem').read()); k=parsePEMKey(open(T+'/dk.pem').read(),private=True)
        h=HandshakeSettings(); h.minVersion=h.maxVersion=(3,v&255); h.cipherNames=[ciph]; h.macNames=['sha','md5']; h.keyExchangeNames=['rsa']; h.useEncryptThenMAC=False; h.useExtendedMasterSecret=False
        self.c=TLSConnection(s); self.c.closeSocket=True
        self.c.handshakeServer(certChain=X509CertChain([x]),privateKey=k,reqCert=True,settings=h)
        want=X509(); want.parse(open(T+'/h.pem').read())
        assert self.c.session.clientCertChain.x509List[0].bytes==want.bytes,'client cert'
        open('/tmp/okv','a').write(f'{self.c.getVersionName()}/{self.c.getCipherName()} ')
    def recv(self,n): return bytes(self.c.recv(n))
    def sendall(self,b): self.c.sendall(b)
    def close(self): self.c.sock.close()
def tls(s):
    m=MODE().split()
    if m and m[0]=='strict': return TL(s,int(m[1],16),m[2])
    c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(T+'/d.pem',T+'/dk.pem')
    c.load_verify_locations(T+'/h.pem'); c.verify_mode=ssl.CERT_REQUIRED
    if 'old' in MODE(): c.minimum_version=c.maximum_version=ssl.TLSVersion.TLSv1; c.set_ciphers('AES256-SHA:@SECLEVEL=0')
    return c.wrap_socket(s,server_side=True)
def rx(s,n):
    b=b''
    while len(b)<n:
        x=s.recv(n-len(b))
        if not x: raise EOFError
        b+=x
    return b
def lockd(s):
    sess=False
    while True:
        q=plistlib.loads(rx(s,struct.unpack('>I',rx(s,4))[0])); r={'Request':q['Request']}; up=False
        if q['Request']=='QueryType': r['Type']='com.apple.mobile.lockdown'
        elif q['Request']=='StartSession':
            if q['HostID']!='HOST-1': r['Error']='InvalidHostID'
            else: r.update(SessionID='S',EnableSessionSSL=True); up=True
        elif q['Request']=='GetValue':
            v={'DeviceName':"Test’s iPod touch",'ProductType':'iPod9,1','ProductVersion':'5.1.1' if 'strict' in MODE() else '15.8.3','UniqueDeviceID':'00mock','DeviceClass':'iPod'}
            k=q.get('Key'); r['Value']=v if k is None else v.get(k,'')
        elif q['Request']=='StartService':
            pass
        if q['Request']=='StartService':
            if 'locked' in MODE(): r['Error']='PasswordProtected'
            elif not sess: r['Error']='SessionInactive'
            else: r.update(Port=5555,EnableServiceSSL='old' not in MODE() and 'plainafc' not in MODE(),Service=q['Service'])
        b=plistlib.dumps(r); s.sendall(struct.pack('>I',len(b))+b)
        if up: s=tls(s); sess=True
def afc(s):
    if 'old' not in MODE() and 'plainafc' not in MODE(): s=tls(s)
    fh={}; nx=1; got=0
    while True:
        m,n,t,seq,op=struct.unpack('<8sQQQQ',rx(s,40)); b=rx(s,n-40); assert m==b'CFA6LPAA'
        def out(o,d): s.sendall(struct.pack('<8sQQQQ',m,40+len(d),40+len(d) if o!=2 else 40,seq,o)+d)
        P=lambda x:os.path.join(R,x.rstrip(b'\0').decode().lstrip('/'))
        try:
            if op==3: out(2,b''.join(x.encode()+b'\0' for x in ['.','..']+os.listdir(P(b))))
            elif op==10:
                st=os.stat(P(b)); out(2,b'\0'.join(x.encode() for x in ['st_size',str(st.st_size),'st_blocks','8','st_nlink','1','st_ifmt','S_IFDIR' if os.path.isdir(P(b)) else 'S_IFREG','st_mtime','0','st_birthtime','0'])+b'\0')
            elif op==13:
                assert struct.unpack('<Q',b[:8])[0]==1,'WRITE ATTEMPT'
                if 'badfile' in MODE() and b'BBBB' in b: out(1,struct.pack('<Q',10)); continue
                fh[nx]=open(P(b[8:]),'rb'); out(14,struct.pack('<Q',nx)); nx+=1
            elif op==15:
                h,l=struct.unpack('<QQ',b); d=fh[h].read(l); got+=len(d)
                if 'slow' in MODE(): time.sleep(.15)
                if 'drop' in MODE() and got>400000 and 'wal' not in fh[h].name and 'sqlite' not in fh[h].name: s.close(); open('/tmp/mode','w').write('gone'); return
                out(2,d)
            elif op==17: h,w,o=struct.unpack('<QQq',b); fh[h].seek(o,w); out(1,bytes(8))
            elif op==20: fh.pop(struct.unpack('<Q',b)[0]).close(); out(1,bytes(8))
            else: print('UNEXPECTED OP',op,flush=True); out(1,struct.pack('<Q',7))
        except (FileNotFoundError,NotADirectoryError): out(1,struct.pack('<Q',8))
class H(socketserver.BaseRequestHandler):
    def handle(self):
        s=self.request
        try:
            while True:
                n,v,t,tag=struct.unpack('<IIII',rx(s,16)); q=plistlib.loads(rx(s,n-16)); go=0
                k=q['MessageType']
                if k=='ListDevices': r={'DeviceList':[] if 'gone' in MODE() else [{'DeviceID':3,'MessageType':'Attached','Properties':{'ConnectionType':'USB','DeviceID':3,'SerialNumber':'00mock','ProductID':4778,'LocationID':0}}]}
                elif k=='ReadPairRecord': r={'MessageType':'Result','Number':2} if 'untrusted' in MODE() else {'PairRecordData':plistlib.dumps(PAIR,fmt=plistlib.FMT_BINARY if 'old' in MODE() else plistlib.FMT_XML)}
                elif k=='ReadBUID': r={'BUID':'BUID-1'}
                elif k=='Connect': p=q['PortNumber']; go=(p&255)<<8|p>>8; r={'MessageType':'Result','Number':0 if go in(62078,5555) else 3}
                else: r={'MessageType':'Result','Number':0}
                b=plistlib.dumps(r); s.sendall(struct.pack('<IIII',16+len(b),1,8,tag)+b)
                if go==62078: return lockd(s)
                if go==5555: return afc(s)
        except (EOFError,ConnectionError,ssl.SSLEOFError,OSError) as e:
            if isinstance(e,ssl.SSLError) and not isinstance(e,ssl.SSLEOFError): print('TLS',e,flush=True)
class S(socketserver.ThreadingTCPServer): allow_reuse_address=True; daemon_threads=True
S(('127.0.0.1',27015),H).serve_forever()
