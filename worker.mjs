const reply=(status,data=null)=>new Response(data===null?null:JSON.stringify(data),{status,headers:{
 'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'
}})
const digest=s=>crypto.subtle.digest('SHA-256',new TextEncoder().encode(s))
const hex=b=>Array.from(new Uint8Array(b),n=>n.toString(16).padStart(2,'0')).join('')
export default {
 async fetch(req,env){
  const u=new URL(req.url)
  if(req.method!=='POST'||!['/api/list','/api/invite','/api/reply'].includes(u.pathname))return reply(404)
  if(req.headers.get('Origin')!==u.origin||req.headers.get('Content-Type')!=='application/json')return reply(403)
  const n=Number(req.headers.get('Content-Length'))
  if(!n||n>24000)return reply(413)
  let body
  try{body=await req.json()}catch{return reply(400)}
  if(!body||typeof body!=='object')return reply(400)
  try{
   if(u.pathname==='/api/reply'){
    const {ticket,answers:a}=body
    if(typeof ticket!=='string'||!/^[a-f0-9-]{36}$/.test(ticket)||!Array.isArray(a)||a.length!==8||
     !['Сериал','Дорама','Мультик'].includes(a[0])||!a.every((v,i)=>typeof v==='string'&&v.trim()&&v.length<=([5,7].includes(i)?900:180)))return reply(400)
    const hash=hex(await digest(ticket))
    const result=await env.DB.prepare("UPDATE cards SET answers=?, received=CURRENT_TIMESTAMP WHERE id=? AND answers IS NULL").bind(JSON.stringify(a),hash).run()
    if(result.meta.changes===1)return reply(201)
    const prev=await env.DB.prepare("SELECT answers FROM cards WHERE id=?").bind(hash).first()
    if(!prev)return reply(403)
    return reply(prev.answers===JSON.stringify(a)?201:409)
   }
   if(!env.OWNER_PASSWORD||env.OWNER_PASSWORD.length<20||env.OWNER_PASSWORD==='REPLACE_WITH_RANDOM_PASSWORD')return reply(503)
   if(typeof body.password!=='string'||!crypto.subtle.timingSafeEqual(await digest(body.password),await digest(env.OWNER_PASSWORD)))return reply(403)
   await env.DB.prepare('CREATE TABLE IF NOT EXISTS cards(id TEXT PRIMARY KEY, answers TEXT, received TEXT)').run()
   if(u.pathname==='/api/invite'){
    const ticket=crypto.randomUUID()
    await env.DB.prepare("INSERT INTO cards(id) VALUES (?)").bind(hex(await digest(ticket))).run()
    return reply(201,{ticket})
   }
   const rows=await env.DB.prepare("SELECT answers, received FROM cards WHERE answers IS NOT NULL ORDER BY received DESC LIMIT 50").all()
   return reply(200,rows.results.map(row=>({received:row.received,answers:JSON.parse(row.answers)})))
  }catch{return reply(503)}
 }
}