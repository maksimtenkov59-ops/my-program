require('dotenv').config();
const express = require('express');
const session = require('express-session');
const fs = require('fs');
const path = require('path');
const app = express();
const PORT = process.env.PORT || 3000;
const CONFIG = path.join(__dirname, 'site-config.json');
if (!process.env.ADMIN_PASSWORD || !process.env.SESSION_SECRET) {
  console.error('Укажи ADMIN_PASSWORD и SESSION_SECRET в .env или переменных окружения.');
  process.exit(1);
}
app.set('trust proxy', 1);
app.use(express.json({limit:'50kb'}));
app.use(session({secret:process.env.SESSION_SECRET,resave:false,saveUninitialized:false,cookie:{httpOnly:true,sameSite:'strict',secure:process.env.NODE_ENV==='production',maxAge:8*60*60*1000}}));
function clientIp(req){let ip=String(req.ip||req.socket.remoteAddress||'').trim();if(ip.startsWith('::ffff:'))ip=ip.slice(7);if(ip==='::1')ip='127.0.0.1';return ip;}
function allowedIp(req){const list=String(process.env.ADMIN_IP||'').split(',').map(x=>x.trim()).filter(Boolean).map(x=>x.startsWith('::ffff:')?x.slice(7):(x==='::1'?'127.0.0.1':x));return list.length>0&&list.includes(clientIp(req));}
function readConfig(){try{return JSON.parse(fs.readFileSync(CONFIG,'utf8'))}catch{return {socials:{telegram:'',vk:'',youtube:''},names:{}}}}
function writeConfig(c){fs.writeFileSync(CONFIG,JSON.stringify(c,null,2),'utf8')}
function admin(req,res,next){if(!allowedIp(req))return res.status(403).json({error:'IP_NOT_ALLOWED'});if(req.session&&req.session.admin===true)return next();return res.status(401).json({error:'Unauthorized'})}
app.get('/api/config',(req,res)=>{const c=readConfig();res.json({socials:c.socials||{},names:c.names||{}})});
// Stage 1: verify the visitor's public IP before revealing the password form.
app.get('/api/admin/access',(req,res)=>{if(!process.env.ADMIN_IP)return res.status(503).json({allowed:false,message:'Владелец ещё не указал разрешённый IP в настройках хостинга.'});if(!allowedIp(req))return res.status(403).json({allowed:false,message:'Доступ запрещён: IP-адрес не совпадает с разрешённым адресом владельца.'});return res.json({allowed:true})});
// Stage 2: password check, with IP checked again on the server.
app.post('/api/admin/login',(req,res)=>{if(!allowedIp(req))return res.status(403).json({error:'IP_NOT_ALLOWED'});const p=String(req.body?.password||'');if(p!==process.env.ADMIN_PASSWORD)return res.status(401).json({error:'Invalid password'});req.session.admin=true;res.json({ok:true})});
app.post('/api/admin/logout',(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.post('/api/admin/socials',admin,(req,res)=>{const c=readConfig();const input=req.body?.socials||{};const clean={};for(const k of ['telegram','vk','youtube']){const v=String(input[k]||'').trim();if(v&&!/^https:\/\//i.test(v))return res.status(400).json({error:'Links must start with https://'});clean[k]=v;}c.socials=clean;writeConfig(c);res.json({ok:true})});
app.post('/api/admin/names',admin,(req,res)=>{const key=String(req.body?.key||'');const name=String(req.body?.name||'').trim();if(!/^(acc|skins):[\w-]{1,24}$/.test(key)||!name||name.length>80)return res.status(400).json({error:'Invalid name'});const c=readConfig();c.names=c.names||{};c.names[key]=name;writeConfig(c);res.json({ok:true})});
app.use(express.static(path.join(__dirname,'public')));
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.listen(PORT,()=>console.log(`RADMIR VISUAL listening on ${PORT}`));
