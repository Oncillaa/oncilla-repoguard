// Dev/demo server. Only known application assets are mapped; never serves the inspected folder.
import http from 'node:http';
import fs from 'node:fs/promises';
const assets=['index.html','assets/mark.svg','assets/instrument.svg','src/app.mjs','src/engine.mjs','src/worker.mjs','src/intake.mjs','src/i18n.mjs','src/demo.mjs','src/style.css'];
const mime={jpg:'image/jpeg',webp:'image/webp',html:'text/html; charset=utf-8',svg:'image/svg+xml',css:'text/css; charset=utf-8',mjs:'text/javascript; charset=utf-8'};
const port=Number(process.argv[2]??4173);
if(!Number.isInteger(port)||port<0||port>65535)throw new Error('Port must be 0–65535');
const server=http.createServer(async(req,res)=>{
  const raw=(req.url||'/').split('?')[0];const path=raw==='/'?'index.html':raw.slice(1);
  if(!['GET','HEAD'].includes(req.method)){res.writeHead(405,{Allow:'GET, HEAD'}).end();return;}
  if(!assets.includes(path)){res.writeHead(404).end();return;}
  try{const b=await fs.readFile(new URL('./'+path,import.meta.url));res.writeHead(200,{'Content-Type':mime[path.split('.').at(-1)],'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'});res.end(req.method==='HEAD'?undefined:b);}
  catch{res.writeHead(500).end();}
});
server.listen(port,'127.0.0.1',()=>console.log('RepoGuard: http://127.0.0.1:'+server.address().port+'/'));
