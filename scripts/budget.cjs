require('./check.cjs')
const {spawn}=require('node:child_process')
const os=require('node:os')
const [, ,stage,entry,...args]=process.argv
const heap={typecheck:236,assets:168,suite:200,install:224,generate:288,compile:352,bundle:320,test:288,probe:96,api:160,web:144}[stage]
const child=spawn(process.execPath,['--max-old-space-size='+heap,entry,...args],{stdio:'inherit'})
let min=Infinity,slow=0,last=Date.now()
const timer=setInterval(()=>{
 const now=Date.now(),free=Math.floor(os.freemem()/1048576)
 min=Math.min(min,free)
 slow=now-last>2500?slow+1:0
 last=now
 if(free<240||slow>=2){
   console.error('Stopping this project task due to pressure')
   clearInterval(timer)
   child.kill()
 }
},500)
child.on('exit',code=>{clearInterval(timer);console.log('Lowest sampled free MiB',min);process.exitCode=code??1})
