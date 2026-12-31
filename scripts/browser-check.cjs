const {execFile}=require('node:child_process')
const fs=require('node:fs')
const path=require('node:path')
const os=require('node:os')
const assert=require('node:assert/strict')
const profile=fs.mkdtempSync(path.resolve(__dirname,'../.cache/browser-'))
const child=execFile('C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',[
 '--headless=new','--no-first-run','--no-default-browser-check','--disable-background-networking',
 '--disable-sync','--disable-extensions','--disable-component-update','--disable-gpu',
 '--renderer-process-limit=1','--user-data-dir='+profile,'--disk-cache-dir='+path.join(profile,'cache'),
 '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1','--dump-dom','--virtual-time-budget=5000',
 'http://127.0.0.1:5178/incidents'
],{windowsHide:true,timeout:25000},(error,html)=>{
 clearInterval(timer)
 console.log('Minimum free MiB',min)
 if(error)throw Error('Headless browser did not finish: '+error.code)
 assert.match(html,/Sign in/)
 assert.match(html,/First run setup/)
 assert.match(html,/type="password"/)
 assert.doesNotMatch(html,/Incident Management/)
 console.log('Browser rendered sign-in and protected the incidents page')
})
let min=Infinity
const timer=setInterval(()=>{
 min=Math.min(min,Math.floor(os.freemem()/1048576))
 if(min<260&&!child.killed)child.kill()
},300)
