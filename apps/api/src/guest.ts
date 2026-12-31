import {BadRequestException,Controller,Get,Post,Req,UnauthorizedException} from '@nestjs/common'
import {Throttle} from '@nestjs/throttler'
import {randomBytes,randomUUID} from 'node:crypto'
import {JwtService} from '@nestjs/jwt'
import type {Request} from 'express'

// A separate, process-local signing key keeps demo tickets out of account sessions.
const signer=new JwtService({secret:randomBytes(32)})
const lifetime=600
const audience='cybershield-demo'
export function guestSession(){
 const exp=Math.floor(Date.now()/1000)+lifetime
 return {ticket:'guest_'+signer.sign({exp,aud:audience,jti:randomUUID()},{algorithm:'HS256'}),expires:exp*1000}
}
export function checkGuest(header?:string){
 if(!header?.startsWith('Bearer guest_')||header.length>600)throw new UnauthorizedException()
 try{
  signer.verify(header.slice('Bearer guest_'.length),{algorithms:['HS256'],audience,maxAge:lifetime})
 }catch{throw new UnauthorizedException()}
}

// Explicit fixtures only. No DB, collector, user, audit or live Socket.IO dependencies.
const cases=[
 {id:'INC-101',asset:'training-gateway',ip:'192.0.2.11',rule:'Repeated failed logins',risk:84,count:8,
  event:'Sign-in denied',alert:'Investigating',incident:'Investigating',action:'Review authentication history and confirm MFA enrollment.'},
 {id:'INC-102',asset:'training-api',ip:'198.51.100.23',rule:'Unauthorized API activity',risk:68,count:5,
  event:'API access denied',alert:'Acknowledged',incident:'Assigned',action:'Check endpoint permissions and review the client role.'},
 {id:'INC-103',asset:'training-worker',ip:'203.0.113.7',rule:'Resource utilization spike',risk:48,count:3,
  event:'CPU threshold exceeded',alert:'Resolved',incident:'Closed',action:'Scheduled batch processing confirmed. Utilization returned to baseline.'}
]
@Controller('guest')
export class Guest {
 @Post('session')
 @Throttle({default:{limit:10,ttl:60000}})
 start(@Req() r:Request){
  if(Object.keys(r.query).length||!r.body||Array.isArray(r.body)||Object.keys(r.body).length)throw new BadRequestException()
  return guestSession()
 }
 @Get('snapshot')
 @Throttle({default:{limit:60,ttl:60000}})
 snapshot(@Req() r:Request){
  checkGuest(r.headers.authorization)
  if(Object.keys(r.query).length)throw new BadRequestException()
  return {synthetic:true,cases}
 }
}
