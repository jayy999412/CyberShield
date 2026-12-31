// Keep the entire PDF ASCII so stream lengths and xref offsets are byte exact.
function literal(text:string){
 return text.replace(/[^\x20-\x7e]/g,c=>'\\u'+c.charCodeAt(0).toString(16).padStart(4,'0')).replace(/[\\()]/g,'\\$&')
}
export function reportPdf(report:Record<string,unknown>){
 const summary=report.summary as Record<string,unknown>
 const lines:string[]=[]
 function line(value:string){
 const ascii=value.replace(/[^\x20-\x7e]/g,c=>'\\u'+c.charCodeAt(0).toString(16).padStart(4,'0'))
 for(let i=0;i<ascii.length;i+=98)lines.push(ascii.slice(i,i+98))
 }
 for(const [key,value] of Object.entries(summary))line(key.toUpperCase()+'   '+(typeof value==='string'?value:JSON.stringify(value)))
 for(const section of ['rows','incidents']){
 if(section==='incidents'&&summary.kind==='Incident')continue
 line('--- '+section.toUpperCase()+' ---')
 for(const [i,row] of (report[section] as Record<string,unknown>[]).entries()){
 line('#'+(i+1)+'  '+String(row.created??''))
 for(const [key,value] of Object.entries(row)){
 if(key!=='created'&&value!==null&&value!=='')line('  '+key+'  '+JSON.stringify(value))
 }
 }
 }
 const pages=Math.max(1,Math.ceil(lines.length/55))
 const objects=['<< /Type /Catalog /Pages 2 0 R >>',
 '<< /Type /Pages /Count '+pages+' /Kids ['+Array.from({length:pages},(_,i)=>(4+2*i)+' 0 R').join(' ')+'] >>',
 '<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>']
 for(let i=0;i<pages;i++){
 const heading='CyberShield  /  '+summary.scope+'  /  '+summary.kind+'  /  '+(i+1)+' of '+pages
 const stream='0.04 0.12 0.21 rg 0 776 612 66 re f\nBT 1 1 1 rg /F 13 Tf 38 801 Td ('+literal(heading)+') Tj ET\nBT 0.04 0.12 0.21 rg /F 9 Tf 38 752 Td 13 TL\n'+
 lines.slice(i*55,i*55+55).map(s=>'('+literal(s)+") Tj T*\n").join('')+'ET\n'
 objects.push('<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Resources << /Font << /F 3 0 R >> >> /Contents '+(5+i*2)+' 0 R >>','<< /Length '+stream.length+' >>\nstream\n'+stream+'endstream')
 }
 let pdf='%PDF-1.4\n'
 const offsets=['0000000000 65535 f \n']
 objects.forEach((obj,i)=>{
 offsets.push(String(pdf.length).padStart(10,'0')+' 00000 n \n')
 pdf+=(i+1)+' 0 obj\n'+obj+'\nendobj\n'
 })
 return pdf+'xref\n0 '+offsets.length+'\n'+offsets.join('')+'trailer\n<< /Size '+offsets.length+' /Root 1 0 R >>\nstartxref\n'+pdf.length+'\n%%EOF\n'
}
