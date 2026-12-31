import {CanActivate,ExecutionContext,Injectable,UnauthorizedException,ForbiddenException,ServiceUnavailableException} from '@nestjs/common'
import {Prisma,PrismaClient,User} from '@prisma/client'
import {PrismaPg} from '@prisma/adapter-pg'
import {neonUrl} from './neon'
import {PrismaBetterSqlite3} from '@prisma/adapter-better-sqlite3'
import {JwtService} from '@nestjs/jwt'
import {randomBytes} from 'node:crypto'
import {resolve} from 'node:path'
import {existsSync,mkdirSync,readFileSync,writeFileSync} from 'node:fs'
import {hash,redact} from './domain'
import {z} from 'zod'
import {cloudSecrets} from './cloud-secrets'
import type {Request} from 'express'
export const cloud=process.env.RENDER==='true'||process.env.CYBERSHIELD_CLOUD==='true'
function httpsOrigin(value:unknown){
 const s=z.string().url().parse(value)
 const u=new URL(s)
 if(u.protocol!=='https:'||u.origin!==s)throw Error('Expected exact HTTPS origin')
 return s
}
export const origin=cloud?httpsOrigin(process.env.WEB_ORIGIN):'http://127.0.0.1:5178'
export const port=cloud?z.coerce.number().int().min(1).max(65535).parse(process.env.PORT):3010
export const testing=process.env.NODE_ENV==='test'
z.enum(['development','production','test']).optional().parse(process.env.NODE_ENV)
const keys=cloud?cloudSecrets(process.env):undefined
const root=resolve(__dirname,'../../../data')
mkdirSync(root,{recursive:true})
export const file=resolve(root,testing?'test-'+randomBytes(10).toString('hex')+'.db':'cybershield.db')
export const db=new PrismaClient({adapter:cloud&&!testing?new PrismaPg({connectionString:neonUrl(process.env.CYBERSHIELD_DATABASE_URL),max:3,connectionTimeoutMillis:15000}):new PrismaBetterSqlite3({url:'file:'+file.replaceAll('\\','/')})})
const secretFile=resolve(root,'jwt.key')
export const nonce=()=>randomBytes(32).toString('hex')
if(!cloud&&!testing&&!existsSync(secretFile))writeFileSync(secretFile,nonce(),{flag:'wx',mode:0o600})
const secret=keys?.secret??z.string().regex(/^[a-f0-9]{64}$/).parse(testing?nonce():readFileSync(secretFile,'utf8'))
export const jwt=new JwtService({secret,signOptions:{expiresIn:'10m',algorithm:'HS256'}})
export const setup=keys?.setup??nonce()
export const roles=['Administrator','SOC Analyst','Security Viewer'] as const
export const safe={id:true,email:true,role:true,active:true,created:true}
export type Actor=Pick<User,'id'|'email'|'role'|'active'> & {sid:string}
export type Req=Request & {actor:Actor}
export type Tx=Prisma.TransactionClient
export async function audit(tx:Tx,actor:string,action:string,resource:string,result='OK',metadata=''){
 const latest=await tx.auditLog.findFirst({orderBy:[{created:'desc'},{id:'desc'}]})
 const previous=latest?.digest??'root'
 const created=new Date(Math.max(Date.now(),(latest?.created.getTime()??0)+1))
 const data={actor,action,resource,result,metadata:redact(metadata),previous,created}
 return tx.auditLog.create({data:{...data,digest:hash(JSON.stringify(data))}})
}
export async function authenticate(token:string):Promise<Actor>{
 try{
 const p=jwt.verify<{sid:string,sub:string}>(token,{algorithms:['HS256']})
 const s=await db.refreshToken.findUniqueOrThrow({where:{id:p.sid},include:{userIdRef:{select:safe}}})
 if(s.revoked||s.expires<=new Date()||!s.userIdRef.active||p.sub!==s.userId)throw Error()
 return {...s.userIdRef,sid:s.id}
 }catch{throw new UnauthorizedException()}
}
@Injectable()
export class Guard implements CanActivate{
 async canActivate(ctx:ExecutionContext){
 const r=ctx.switchToHttp().getRequest<Req>()
 if(!r.path.startsWith('/api/v1/')||!/^[a-z/]+$/.test(r.path.slice(8)))throw new ForbiddenException()
 const path=r.path.slice(8).replace(/\/$/,'')
 if(path==='guest/snapshot'&&r.method==='GET')return true // Guest.snapshot verifies its independent signature.
 if(r.headers.authorization?.startsWith('Bearer guest_'))throw new ForbiddenException()
 if(path==='guest/session'&&r.method==='POST')return true
 if(['auth/login','auth/setup','auth/refresh','health'].includes(path))return true
 const a=r.actor=await authenticate(r.headers.authorization?.replace(/^Bearer /,'')??'')
 const group=path.split('/')[0]!
 if(cloud){
   if(group==='collectors'||path==='intelligence/legacy'||path==='intelligence/classify')throw new ForbiddenException()
   if(r.method==='POST'){
     if(group==='events'||group==='assets')throw new ForbiddenException()
     if((group==='alerts'||group==='incidents')&&r.body?.sim!==true)throw new ForbiddenException()
   }
 }
 const admin=['users','audit','settings','collectors'].includes(group)||(['assets','rules'].includes(group)&&r.method!=='GET')
 if(admin&&a.role!==roles[0])throw new ForbiddenException()
 if(r.method!=='GET'&&a.role===roles[2]&&!['auth','reports'].includes(group))throw new ForbiddenException()
 return true
 }
}
let pending=0
let tail=Promise.resolve()
export function serial<T>(fn:()=>Promise<T>){
 if(pending>=16)return Promise.reject(new ServiceUnavailableException('Queue full'))
 pending++
 const result=tail.then(fn).finally(()=>{pending--})
 tail=result.then(()=>{},()=>{})
 return result
}
export async function drain(){await tail;await db.$disconnect()}
