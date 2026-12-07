import os, sqlite3, secrets, hashlib, hmac, time
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

DB=os.getenv("DATABASE_PATH","restaurant.db")
SECRET=os.getenv("SECRET_KEY","CHANGE_THIS_SECRET_BEFORE_DEPLOY")
app=FastAPI(title="RESTAURAN API",version="0.1.0")
app.add_middleware(CORSMiddleware,allow_origins=os.getenv("ALLOWED_ORIGINS","*").split(","),allow_methods=["*"],allow_headers=["*"])

def conn():
 c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; return c
def pw_hash(p):
 s=secrets.token_hex(16); d=hashlib.pbkdf2_hmac("sha256",p.encode(),s.encode(),240000).hex(); return s+"$"+d
def pw_ok(p,v):
 try:
  s,d=v.split("$",1); return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256",p.encode(),s.encode(),240000).hex(),d)
 except ValueError: return False
def init():
 with conn() as c:
  c.executescript("""CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE,full_name TEXT,role TEXT,password_hash TEXT,active INTEGER DEFAULT 1);
  CREATE TABLE IF NOT EXISTS menu(id INTEGER PRIMARY KEY,name TEXT,price INTEGER,active INTEGER DEFAULT 1);
  CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY,area TEXT,table_name TEXT,status TEXT,total INTEGER,payment TEXT,created_at TEXT,created_by INTEGER);
  CREATE TABLE IF NOT EXISTS order_items(id INTEGER PRIMARY KEY,order_id INTEGER,item_name TEXT,quantity INTEGER,unit_price INTEGER);
  CREATE TABLE IF NOT EXISTS stock(id INTEGER PRIMARY KEY,name TEXT UNIQUE,quantity REAL,unit TEXT);""")
  if not c.execute("SELECT id FROM users WHERE username='admin'").fetchone():
   c.execute("INSERT INTO users(username,full_name,role,password_hash) VALUES(?,?,?,?)",(os.getenv("ADMIN_USERNAME","admin"),"Super Admin","super_admin",pw_hash(os.getenv("ADMIN_PASSWORD","ChangeMe123!"))))
  if c.execute("SELECT COUNT(*) n FROM menu").fetchone()["n"]==0:
   c.executemany("INSERT INTO menu(name,price) VALUES(?,?)",[("Osh",35000),("Manti",8000),("Lag'mon",30000),("Choy",5000)])
@app.on_event("startup")
def startup(): init()
def token(uid,role):
 exp=str(int(time.time())+43200); body=str(uid)+":"+role+":"+exp; sig=hmac.new(SECRET.encode(),body.encode(),hashlib.sha256).hexdigest(); return body+":"+sig
def auth(authorization:str|None=Header(default=None)):
 if not authorization or not authorization.startswith("Bearer "): raise HTTPException(401,"Login talab qilinadi")
 try:
  uid,role,exp,sig=authorization[7:].split(":"); body=uid+":"+role+":"+exp
  if int(exp)<int(time.time()) or not hmac.compare_digest(sig,hmac.new(SECRET.encode(),body.encode(),hashlib.sha256).hexdigest()): raise ValueError()
 except Exception: raise HTTPException(401,"Token yaroqsiz")
 with conn() as c: u=c.execute("SELECT id,username,full_name,role,active FROM users WHERE id=?",(int(uid),)).fetchone()
 if not u or not u["active"] or u["role"]!=role: raise HTTPException(401,"Hisob faol emas")
 return dict(u)
def allow(*roles):
 def dep(u=Depends(auth)):
  if u["role"] not in roles: raise HTTPException(403,"Ruxsat yo'q")
  return u
 return dep
class Login(BaseModel): username:str; password:str
class MenuData(BaseModel): name:str=Field(min_length=1,max_length=100); price:int=Field(ge=0)
class UserData(BaseModel): username:str=Field(min_length=3); full_name:str; password:str=Field(min_length=8); role:str
class Item(BaseModel): menu_id:int; quantity:int=Field(gt=0,le=1000)
class OrderData(BaseModel): area:str; table_name:str; items:list[Item]
class Status(BaseModel): status:str
class Payment(BaseModel): method:str
class StockData(BaseModel): name:str; quantity:float; unit:str

@app.get("/")
def root(): return {"app":"RESTAURAN API","status":"ok","docs":"/docs"}
@app.get("/health")
def health(): return {"status":"healthy"}
@app.post("/api/login")
def login(x:Login):
 with conn() as c: u=c.execute("SELECT * FROM users WHERE username=?",(x.username,)).fetchone()
 if not u or not u["active"] or not pw_ok(x.password,u["password_hash"]): raise HTTPException(401,"Login yoki parol noto'g'ri")
 return {"access_token":token(u["id"],u["role"]),"token_type":"bearer","user":{"id":u["id"],"username":u["username"],"full_name":u["full_name"],"role":u["role"]}}
@app.get("/api/me")
def me(u=Depends(auth)): return u
@app.get("/api/menu")
def menu(u=Depends(auth)):
 with conn() as c: return [dict(x) for x in c.execute("SELECT id,name,price FROM menu WHERE active=1 ORDER BY name")]
@app.post("/api/menu")
def add_menu(x:MenuData,u=Depends(allow("super_admin"))):
 with conn() as c: cur=c.execute("INSERT INTO menu(name,price) VALUES(?,?)",(x.name,x.price)); return {"id":cur.lastrowid}
@app.put("/api/menu/{mid}")
def edit_menu(mid:int,x:MenuData,u=Depends(allow("super_admin"))):
 with conn() as c:
  q=c.execute("UPDATE menu SET name=?,price=? WHERE id=?",(x.name,x.price,mid))
  if not q.rowcount: raise HTTPException(404,"Taom topilmadi")
 return {"message":"Menyu yangilandi"}
@app.post("/api/users")
def add_user(x:UserData,u=Depends(allow("super_admin"))):
 roles={"super_admin","admin","waiter","kitchen","cashier","store"}
 if x.role not in roles: raise HTTPException(400,"Rol noto'g'ri")
 try:
  with conn() as c: cur=c.execute("INSERT INTO users(username,full_name,role,password_hash) VALUES(?,?,?,?)",(x.username,x.full_name,x.role,pw_hash(x.password))); return {"id":cur.lastrowid}
 except sqlite3.IntegrityError: raise HTTPException(409,"Login band")
@app.get("/api/users")
def users(u=Depends(allow("super_admin"))):
 with conn() as c: return [dict(x) for x in c.execute("SELECT id,username,full_name,role,active FROM users")]
@app.post("/api/orders")
def new_order(x:OrderData,u=Depends(allow("super_admin","admin","waiter"))):
 if x.area not in {"1-zal","2-zal","kabina"} or not x.items: raise HTTPException(400,"Hudud yoki buyurtma noto'g'ri")
 with conn() as c:
  total=0; lines=[]
  for it in x.items:
   m=c.execute("SELECT id,name,price FROM menu WHERE id=? AND active=1",(it.menu_id,)).fetchone()
   if not m: raise HTTPException(400,"Menyu elementi topilmadi")
   total+=m["price"]*it.quantity; lines.append((m["name"],it.quantity,m["price"]))
  cur=c.execute("INSERT INTO orders(area,table_name,status,total,created_at,created_by) VALUES(?,?,?,?,?,?)",(x.area,x.table_name,"Yangi",total,datetime.now(timezone.utc).isoformat(),u["id"]))
  for name,q,price in lines: c.execute("INSERT INTO order_items(order_id,item_name,quantity,unit_price) VALUES(?,?,?,?)",(cur.lastrowid,name,q,price))
 return {"id":cur.lastrowid,"status":"Yangi","total":total}
@app.get("/api/orders")
def orders(u=Depends(auth)):
 with conn() as c:
  out=[]
  for o in c.execute("SELECT * FROM orders ORDER BY id DESC LIMIT 500"):
   d=dict(o); d["items"]=[dict(i) for i in c.execute("SELECT item_name,quantity,unit_price FROM order_items WHERE order_id=?",(o["id"],))]; out.append(d)
  return out
@app.patch("/api/orders/{oid}/status")
def status(oid:int,x:Status,u=Depends(allow("super_admin","admin","kitchen"))):
 if x.status not in {"Yangi","Tayyorlanmoqda","Tayyor","To'landi","Bekor qilindi"}: raise HTTPException(400,"Status noto'g'ri")
 with conn() as c:
  q=c.execute("UPDATE orders SET status=? WHERE id=?",(x.status,oid))
  if not q.rowcount: raise HTTPException(404,"Buyurtma topilmadi")
 return {"message":"Holat yangilandi"}
@app.post("/api/orders/{oid}/payment")
def payment(oid:int,x:Payment,u=Depends(allow("super_admin","admin","cashier"))):
 if x.method not in {"Naqd","Click","Payme","Uzcard","Humo","Aralash"}: raise HTTPException(400,"To'lov turi noto'g'ri")
 with conn() as c:
  q=c.execute("UPDATE orders SET payment=?,status='To'landi' WHERE id=?",(x.method,oid))
  if not q.rowcount: raise HTTPException(404,"Buyurtma topilmadi")
 return {"message":"To'lov qayd etildi"}
@app.get("/api/stock")
def stock(u=Depends(allow("super_admin","admin","store"))):
 with conn() as c: return [dict(x) for x in c.execute("SELECT * FROM stock ORDER BY name")]
@app.post("/api/stock")
def stock_in(x:StockData,u=Depends(allow("super_admin","admin","store"))):
 with conn() as c:
  c.execute("INSERT INTO stock(name,quantity,unit) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET quantity=quantity+excluded.quantity,unit=excluded.unit",(x.name,x.quantity,x.unit))
  return dict(c.execute("SELECT * FROM stock WHERE name=?",(x.name,)).fetchone())
