// Serve only the compiled SPA and its known Vite assets, without a file watcher.
const {createServer}=require('node:http')
const {join}=require('node:path')
const {readdirSync,createReadStream,accessSync}=require('node:fs')
const root=join(__dirname,'../apps/web/dist')
accessSync(join(root,'index.html'))
const assets=new Map(readdirSync(join(root,'assets')).filter(name=>/^[\w.-]+\.(css|js)$/.test(name)).map(name=>['/assets/'+name,name]))
createServer((req,res)=>{
 const path=req.url.split('?')[0]
 const file=assets.get(path)
 if(req.headers.host!=='127.0.0.1:5178'||!['GET','HEAD'].includes(req.method)||(!file&&!/^\/[a-z/]*$/.test(path)&&path!=='/index.html')){
   res.writeHead(404).end()
   return
 }
 res.setHeader('Content-Security-Policy',"default-src 'self'; connect-src 'self' http://127.0.0.1:3010 ws://127.0.0.1:3010; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; object-src 'none'; base-uri 'none'")
 res.setHeader('X-Content-Type-Options','nosniff')
 res.setHeader('Cache-Control',file?'public,max-age=31536000,immutable':'no-store')
 res.setHeader('Content-Type',(!file?'text/html':file.endsWith('.css')?'text/css':'text/javascript')+'; charset=utf-8')
 if(req.method==='HEAD')return res.end()
 createReadStream(file?join(root,'assets',file):join(root,'index.html')).on('error',()=>res.destroy()).pipe(res)
}).listen(5178,'127.0.0.1',()=>console.log('CyberShield web on http://127.0.0.1:5178'))
