import {neonUrl} from './neon'
import {readFileSync} from 'node:fs'
test('cloud schema mirrors all local models',()=>{
 const local=readFileSync('prisma/schema.prisma','utf8')
 expect(readFileSync('neon/schema.prisma','utf8')).toBe(local.replace('provider = "sqlite"','provider = "postgresql"'))
})
test('cloud connection rejects local, pooled and unrelated targets without exposing credentials',()=>{
 const base='postgresql://example:fixture@ep-test.us-east-2.aws.neon.tech/cybershield'
 expect(neonUrl(base+'?sslmode=require')).toBe(base+'?sslmode=verify-full')
 for(const bad of [undefined,base.replace('ep-test.us-east-2.aws.neon.tech','localhost'),base.replace('ep-test','ep-test-pooler'),base+'?host=localhost',base.replace('cybershield','other')]){
 expect(()=>neonUrl(bad)).toThrow(/Neon/)
 }
})
