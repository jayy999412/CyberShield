import assert from 'node:assert/strict'
import {diff,readApproved} from '../apps/api/src/passive.ts'
import {reportPdf} from '../apps/web/src/pdf.ts'
const a=new Map([['a','1'],['b','2'],['c','3']])
const b=new Map([['a','1'],['b','3'],['d','4']])
assert.deepEqual(diff(a,b).map(e=>e.message),['b modified','c removed','d added'])
assert.deepEqual(diff(a,a),[])
await assert.rejects(readApproved('.', '../unauthorized'),/Outside approved/)
const report={summary:{kind:'Network',scope:'SIMULATION'},rows:Array.from({length:70},(_,i)=>({id:i,message:'a (b) \\ 中\n'})),incidents:[]}
const pdf=reportPdf(report)
assert.equal(Buffer.byteLength(pdf),pdf.length)
assert.ok(pdf.startsWith('%PDF-1.4')&&pdf.endsWith('%%EOF\n'))
const offset=Number(pdf.match(/startxref\n(\d+)/)[1])
assert.equal(pdf.slice(offset,offset+4),'xref')
const refs=pdf.slice(offset).split('\n').slice(3).filter(line=>line.endsWith(' n '))
assert.ok(refs.length>5)
refs.forEach((row,i)=>assert.ok(pdf.slice(Number(row.slice(0,10))).startsWith((i+1)+' 0 obj\n')))
for(const [,n,stream] of pdf.matchAll(/\/Length (\d+) >>\nstream\n([\s\S]*?)endstream/g))assert.equal(+n,stream.length)
assert.ok(pdf.includes('\\(b\\)'))
console.log('Passed synthetic integrity diff, path rejection, PDF paging, escaping, xref and stream checks')
