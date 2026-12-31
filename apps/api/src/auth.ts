import {Controller,Get,Post,Body,Req as RequestParam,Res,UnauthorizedException,ForbiddenException,ConflictException} from '@nestjs/common'
import {Transform} from 'class-transformer'
import {IsEmail,IsString,Length,IsOptional,IsIn} from 'class-validator'
import {hash as passwordHash,verify,argon2id} from 'argon2'
import {Throttle} from '@nestjs/throttler'
import {randomUUID,timingSafeEqual} from 'node:crypto'
import type {Response} from 'express'
import {cloud,db,setup,audit,serial,nonce,jwt,safe,roles,Req,Tx} from './security'
import {hash} from './domain'
import {ingest} from './pipeline'
import {z} from 'zod'
class Credentials{
 @Transform(({value})=>typeof value==='string'?value.trim():value) @IsEmail() @Length(3,150) email!:string
 @IsString() @Length(12,128) password!:string
 @IsOptional() @IsString() @Length(1,128) code?:string
 @IsOptional() @IsIn(roles) role?:string
}
const options={httpOnly:true,secure:cloud,sameSite:'strict' as const,path:'/api/v1/auth',maxAge:86400000}
async function issue(tx:Tx,userId:string,res:Response,family:string=randomUUID()){
 const token=nonce()
 const s=await tx.refreshToken.create({data:{family,userId,digest:hash(token),expires:new Date(Date.now()+options.maxAge),revoked:false}})
 res.cookie('cs_refresh',token,options)
 return {access:jwt.sign({sub:userId,sid:s.id})}
}
@Controller()
export class Auth{
 @Throttle({default:{limit:5,ttl:60000,blockDuration:60000}})
 @Post('auth/setup') setup(@Body() b:Credentials){
 return serial(async()=>{
 if(!b.code||!timingSafeEqual(Buffer.from(hash(b.code)),Buffer.from(hash(setup)))){
   await db.$transaction(tx=>audit(tx,'anonymous','setup','auth','DENIED'))
   throw new ForbiddenException()
 }
 if(b.password===b.code)throw new ForbiddenException()
 if(await db.user.count())throw new ConflictException()
 return this.create(b,roles[0],'bootstrap')
 })
 }
 async create(b:Credentials,role:string,actor:string){
 const password=await passwordHash(b.password,{type:argon2id})
 return db.$transaction(async tx=>{
 const user=await tx.user.create({data:{email:b.email.toLowerCase(),password,role,active:true},select:safe})
 await audit(tx,actor,'user.create',user.id,'OK',role)
 return user
 })
 }
 @Post('users') add(@Body() b:Credentials,@RequestParam() r:Req){return serial(()=>this.create(b,b.role??roles[2],r.actor.id))}
 @Get('users') users(){return db.user.findMany({select:safe,take:200})}
 @Post('users/update') update(@Body() body:unknown,@RequestParam() r:Req){
 const {id,...data}=z.object({id:z.uuid(),role:z.enum(roles),active:z.boolean()}).strict().parse(body)
 if(id===r.actor.id)throw new ForbiddenException()
 return serial(()=>db.$transaction(async tx=>{
 const user=await tx.user.update({where:{id},data,select:safe})
 await tx.refreshToken.updateMany({where:{userId:id},data:{revoked:true}})
 await audit(tx,r.actor.id,'user.update',id,'OK',JSON.stringify(data))
 return user
 }))
 }
 @Post('auth/login') login(@Body() b:Credentials,@Res({passthrough:true}) res:Response){
 return serial(async()=>{
 const email=b.email.toLowerCase()
 const user=await db.user.findUnique({where:{email}})
 const attempts=await db.loginAttempt.findMany({where:{email,created:{gte:new Date(Date.now()-900000)}},orderBy:{created:'desc'},take:10})
 const failures=attempts.findIndex(a=>a.success)
 const n=failures<0?attempts.length:failures
 const locked=n>=3&&Date.now()-attempts[0]!.created.getTime()<1000*2**(n-2)
 const success=!!(!locked&&user?.active&&await verify(user.password,b.password))
 const result=await db.$transaction(async tx=>{
 await tx.loginAttempt.create({data:{email,success}})
 await audit(tx,user?.id??'unknown','login','auth',success?'OK':locked?'THROTTLED':'DENIED')
 return success?issue(tx,user!.id,res):null
 })
 if(!cloud)await ingest([{type:success?'login_success':'login_failed',username:hash(email),message:'Local authentication',severity:success?0:2,category:'authentication'}],false,'CyberShield')
 if(!result)throw new UnauthorizedException()
 return result
 })
 }
 @Post('auth/refresh') refresh(@RequestParam() r:Req,@Res({passthrough:true}) res:Response){
 return serial(async()=>{
 const digest=hash(r.headers.cookie?.match(/(?:^|; *)cs_refresh=([a-f0-9]{64})(?:;|$)/)?.[1]??'')
 const result=await db.$transaction(async tx=>{
 const old=await tx.refreshToken.findUnique({where:{digest},include:{userIdRef:{select:safe}}})
 if(!old||!old.userIdRef.active||old.expires<=new Date())return null
 if(old.revoked){
 await tx.refreshToken.updateMany({where:{family:old.family},data:{revoked:true}})
 await audit(tx,old.userId,'refresh','auth','REPLAY')
 return null
 }
 await tx.refreshToken.update({where:{digest},data:{revoked:true}})
 return issue(tx,old.userId,res,old.family)
 })
 if(!result)throw new UnauthorizedException()
 return result
 })
 }
 @Get('auth/me') me(@RequestParam() r:Req){return r.actor}
 @Get('auth/sessions') sessions(@RequestParam() r:Req){return db.refreshToken.findMany({where:{userId:r.actor.id,revoked:false,expires:{gt:new Date()}},select:{id:true,created:true,expires:true}})}
 @Post('auth/logout') logout(@RequestParam() r:Req,@Body() body:unknown,@Res({passthrough:true}) res:Response){
 const id=z.object({id:z.uuid().optional()}).parse(body).id??r.actor.sid
 if(id===r.actor.sid)res.clearCookie('cs_refresh',{path:options.path,secure:cloud,sameSite:options.sameSite})
 return serial(()=>db.$transaction(async tx=>{
 const result=await tx.refreshToken.updateMany({where:{userId:r.actor.id,id},data:{revoked:true}})
 await audit(tx,r.actor.id,'logout',id)
 return result
 }))
 }
}
