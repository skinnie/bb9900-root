import socket, threading, sys, time, datetime
listen_port=int(sys.argv[1]); target_port=int(sys.argv[2]); logf=sys.argv[3]
def log(s):
    with open(logf,'a') as f: f.write(s+'\n')
    print(s,flush=True)
def relay(a,b,tag):
    try:
        while True:
            d=a.recv(4096)
            if not d: break
            log('%s %s len=%d hex=%s' % (datetime.datetime.now().strftime('%H:%M:%S.%f'), tag, len(d), d[:1024].hex()))
            b.sendall(d)
    except Exception as e:
        log('%s %s ERR %r' % (datetime.datetime.now().strftime('%H:%M:%S.%f'), tag, e))
    try: b.shutdown(socket.SHUT_WR)
    except Exception: pass
log('proxy listening %d -> %d'%(listen_port,target_port))
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('0.0.0.0',listen_port)); s.listen(16)
while True:
    c,a=s.accept()
    log('%s ACCEPT %s' % (datetime.datetime.now().strftime('%H:%M:%S.%f'), repr(a)))
    try:
        t=socket.create_connection(('127.0.0.1',target_port),timeout=5)
    except Exception as e:
        log('connect target fail %r'%e); c.close(); continue
    t1=threading.Thread(target=relay,args=(c,t,'C>S')); t2=threading.Thread(target=relay,args=(t,c,'S>C'))
    t1.start(); t2.start(); t1.join(); t2.join()
    try: c.close()
    except Exception: pass
    try: t.close()
    except Exception: pass
