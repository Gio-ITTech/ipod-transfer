import sqlite3,os,subprocess,shutil,sys,random
R=sys.argv[1]; N=int(sys.argv[2]) if len(sys.argv)>2 else 0
shutil.rmtree(R,ignore_errors=True)
for d in range(4): os.makedirs(f'{R}/iTunes_Control/Music/F0{d}')
os.makedirs(f'{R}/iTunes_Control/iTunes'); os.makedirs(f'{R}/Purchases')
def ff(p,sec,**t):
    a=[]
    for k,v in t.items(): a+=['-metadata',f'{k}={v}']
    subprocess.run(['ffmpeg','-v','error','-y','-f','lavfi','-i',f'sine=frequency={random.randint(200,900)}:duration={sec}',*a,p],check=True)
M=f'{R}/iTunes_Control/Music'
ff(f'{M}/F00/AAAA.mp3',30); ff(f'{M}/F00/BBBB.m4a',20); ff(f'{M}/F01/CCCC.mp3',5); ff(f'{M}/F01/DDDD.mp3',6)
shutil.copy(f'{M}/F00/BBBB.m4a',f'{M}/F02/EEEE.m4p')
ff(f'{M}/F02/ORPH.mp3',4,title='Orphan Tëst 日本',artist='Tag Artist',album='Tag Album',track='7/12')
ff(f'{M}/F03/ORPM.m4a',4,title='Orphan M4A',artist='Tag Artist',album='Tag Album',track='8/12',album_artist='Tag AA')
ff(f'{M}/F03/NOTG.wav',2); ff(f'{R}/Purchases/9999.m4a',3); open(f'{M}/F03/VIDE.m4v','wb').write(b'x'*99)
db=sqlite3.connect(f'{R}/iTunes_Control/iTunes/MediaLibrary.sqlitedb',isolation_level=None)
db.executescript('''PRAGMA page_size=4096; PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
CREATE TABLE item (item_pid INTEGER PRIMARY KEY, media_type INTEGER NOT NULL DEFAULT 0, title_order INTEGER NOT NULL DEFAULT 0, item_artist_pid INTEGER NOT NULL DEFAULT 0, album_pid INTEGER NOT NULL DEFAULT 0, album_artist_pid INTEGER NOT NULL DEFAULT 0, disc_number INTEGER NOT NULL DEFAULT 0, track_number INTEGER NOT NULL DEFAULT 0, base_location_id INTEGER NOT NULL DEFAULT 0);
CREATE TABLE item_extra (item_pid INTEGER PRIMARY KEY, title TEXT NOT NULL DEFAULT '', sort_title TEXT, total_time_ms NUMERIC NOT NULL DEFAULT 0, year INTEGER NOT NULL DEFAULT 0, location TEXT NOT NULL DEFAULT '', file_size INTEGER NOT NULL DEFAULT 0, copyright TEXT, UNIQUE (item_pid));
CREATE TABLE base_location (base_location_id INTEGER PRIMARY KEY, path TEXT NOT NULL, UNIQUE (path));
CREATE TABLE item_artist (item_artist_pid INTEGER PRIMARY KEY, item_artist TEXT NOT NULL DEFAULT '');
CREATE TABLE album_artist (album_artist_pid INTEGER PRIMARY KEY, album_artist TEXT NOT NULL DEFAULT '');
CREATE TABLE album (album_pid INTEGER PRIMARY KEY, album TEXT NOT NULL DEFAULT '');
INSERT INTO base_location VALUES (0,''),(1,'iTunes_Control/Music/F00'),(2,'iTunes_Control/Music/F01'),(3,'iTunes_Control/Music/F02'),(4,'Purchases'),(5,'iTunes_Control/Music/F03');
INSERT INTO item_artist VALUES (-5000000000000000001,'AC/DC Tribute'),(12,'Béla & Friends'),(13,'CON');
INSERT INTO album_artist VALUES (21,'AC/DC Tribute'),(22,'');
INSERT INTO album VALUES (31,'Live: At "Home"?'),(32,'Quiet...');''')
rows=[(8000000000000000001,-5000000000000000001,31,21,1,1,1,'Thunder <Loud>',30000,'AAAA.mp3',f'{M}/F00/AAAA.mp3'),
(-2,12,32,22,2,3,1,'Second Disc',20000,'BBBB.m4a',f'{M}/F00/BBBB.m4a'),
(3,13,32,22,1,0,2,'Same Name',5000,'CCCC.mp3',f'{M}/F01/CCCC.mp3'),
(4,13,32,22,1,0,2,'Same Name',6000,'DDDD.mp3',f'{M}/F01/DDDD.mp3'),
(5,12,32,22,1,4,3,'Locked Song',20000,'EEEE.m4p',f'{M}/F02/EEEE.m4p'),
(6,12,32,22,1,5,4,'Bought',3000,'9999.m4a',f'{R}/Purchases/9999.m4a'),
(7,12,32,22,1,6,0,'Cloud only',3000,'',None)]
for pid,ar,al,aa,di,tr,b,ti,ms,loc,f in rows:
    db.execute('insert into item(item_pid,item_artist_pid,album_pid,album_artist_pid,disc_number,track_number,base_location_id) values(?,?,?,?,?,?,?)',(pid,ar,al,aa,di,tr,b))
    db.execute('insert into item_extra(item_pid,title,total_time_ms,location,file_size,copyright) values(?,?,?,?,?,?)',(pid,ti,ms,loc,os.path.getsize(f) if f else 0,'c'*9000 if pid==3 else None))
if N:
    db.execute('begin')
    for i in range(N):
        n=f'X{i:05d}.mp3'; p=f'{M}/F03/{n}'; open(p,'wb').write(os.urandom(2000+i))
        db.execute('insert or ignore into album values(?,?)',(1000+i//12,f'Album {i//12}'))
        db.execute('insert or ignore into item_artist values(?,?)',(1000+i//40,f'Artist {i//40}'))
        db.execute('insert into item(item_pid,item_artist_pid,album_pid,track_number,base_location_id) values(?,?,?,?,5)',(100+i,1000+i//40,1000+i//12,i%12+1))
        db.execute('insert into item_extra(item_pid,title,total_time_ms,location,file_size) values(?,?,?,?,?)',(100+i,f'Track number {i}',200000+i,n,2000+i))
    db.execute('commit')
print(os.listdir(f'{R}/iTunes_Control/iTunes')); os._exit(0)  # leave data in the -wal
