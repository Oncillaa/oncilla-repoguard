import {scanRepository,formatReport} from './engine.mjs';
// Worker lifetime is one explicit selection. Only a sanitized report remains.
let report=null;
self.onmessage=({data})=>{
 try{
  if(data.kind==='scan'){
   report=scanRepository(data.items);data.items.length=0;
   self.postMessage({kind:'ready',report});
  }else if(data.kind==='export'&&report){
   self.postMessage({kind:'export',format:data.format,body:formatReport(report,data.format,{locale:data.locale,includePaths:data.includePaths===true})});
  }
 }catch{self.postMessage({kind:'failed'});}
};
