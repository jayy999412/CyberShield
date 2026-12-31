import {expect,test} from '@jest/globals'
import {parseCsv} from '../src/csv'

test('BOM, quoted commas, CRLF and Unicode',()=>{
 expect(parseCsv('\uFEFFtype,message\r\nlogin_failed,"training, caf\u00e9"','events')).toEqual([{type:'login_failed',message:'training, caf\u00e9'}])
})
test('indicator headers',()=>{
 expect(parseCsv('type,value\nIP,192.0.2.11','indicators')).toEqual([{type:'IP',value:'192.0.2.11'}])
})
test.each(['type,type','type,','type,constructor','type,__proto__','type,prototype','type,value','type, unknown'])('reject %s',header=>{
 expect(()=>parseCsv(header+'\na,b','events')).toThrow()
})
test('reject malformed, oversized and cross-schema input',()=>{
 expect(()=>parseCsv('message\n"unfinished','events')).toThrow()
 expect(()=>parseCsv('message\n'+'a'.repeat(4100),'events')).toThrow()
 expect(()=>parseCsv('type,message\na,b','indicators')).toThrow()
})
