import {DatabaseSync} from 'node:sqlite'
import {readFileSync} from 'node:fs'
import assert from 'node:assert/strict'
import {score,indicator,redact,triggered,canMove,csv,fingerprint} from '../apps/api/src/domain.ts'
const db=new DatabaseSync(':memory:')
db.exec(readFileSync('apps/api/prisma/migrations/001_initial/migration.sql','utf8'))
assert.equal(db.prepare("select count(*) as n from sqlite_master where type='table'").get().n,23)
db.exec("insert into Asset(id,host,criticality,sim) values ('a','local',3,0),('b','local',3,1)")
assert.throws(()=>db.exec("insert into Asset(id,host,criticality,sim) values ('c','local',3,1)"),/UNIQUE/)
assert.throws(()=>db.exec("insert into IncidentAlert(id,incidentId,alertId) values ('a','b','c')"),/FOREIGN KEY/)
assert.deepEqual(db.prepare('pragma foreign_key_check').all(),[])
db.close()
assert.equal(score(4,100,20,5,10,7,true).score,100)
assert.equal(score(0,0,0,0,0,0,false).score,0)
assert.equal(indicator('Domain','TEST.example'),'test.example')
assert.throws(()=>indicator('URL','file:///x'))
assert.equal(redact('Authorization: Bearer foo'),'[redacted]')
assert.ok(triggered({type:'login_recovery',threshold:1},'login_success',1,3,false))
assert.ok(!triggered({type:'login_failed',threshold:5},'login_failed',4,0,false))
assert.ok(canMove('Detected','Assigned'))
assert.ok(!canMove('Detected','Closed'))
assert.ok(csv([{a:' =1+1'}]).includes("' =1+1"))
assert.notEqual(fingerprint({sim:false}),fingerprint({sim:true}))
console.log('Passed SQLite migration, isolation, constraints and defensive domain checks')
