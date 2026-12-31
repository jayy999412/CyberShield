export function neonUrl(raw:string|undefined){
 let url:URL
 try {url=new URL(raw??'')}catch{throw Error('Missing or invalid CyberShield Neon URL')}
 if(url.protocol!=='postgresql:'||!/^ep-[a-z0-9-]+\.[a-z0-9.-]+\.neon\.tech$/.test(url.hostname)||
    url.hostname.includes('-pooler.')||!url.username||!url.password||url.pathname!=='/cybershield'||
    (url.port&&url.port!=='5432')||url.hash)
    throw Error('Use the dedicated direct Neon endpoint and cybershield database')
 for(const [name,value] of url.searchParams){
   if(!(name==='sslmode'&&['require','verify-full'].includes(value))&&!(name==='channel_binding'&&value==='require'))
     throw Error('Unexpected Neon connection option')
 }
 url.search='?sslmode=verify-full'
 return url.href
}
