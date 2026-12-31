import {parse} from 'csv-parse/sync'
import {z} from 'zod'

const headers = {
 events: new Set(['occurred','type','host','severity','src','dst','username','message','category','metadata']),
 indicators: new Set(['type','value','category','source','confidence','severity','first','last','expires'])
}

export function parseCsv(text:string,kind:keyof typeof headers){
 try {
  return parse(text,{
   bom:true,skip_empty_lines:true,max_record_size:4096,group_columns_by_name:false,
   columns:(names:string[])=>{
    if(new Set(names).size!==names.length || names.some(name=>!headers[kind].has(name))){
     throw new Error('Invalid headers')
    }
    return names
   }
  })
 } catch {
  throw new z.ZodError([{code:'custom',path:['content'],message:'Check CSV formatting and use unique, supported column names.'}])
 }
}
