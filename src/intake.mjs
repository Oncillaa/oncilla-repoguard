// Inputs are File objects already granted by the browser's file picker.
// Never walk a filesystem, invoke code, fetch a URL or write into the selection.
import {classifyPath, LIMITS} from './engine.mjs';
export const MAX_SELECTION=50000;
export async function collectFiles(files,{directory=false,active=()=>true,onProgress=()=>{}}={}){
  if(files.length>MAX_SELECTION) throw new RangeError('selection-limit');
  const results=[], skipped=[]; let bytes=0, count=0; const paths=new Set();
  for(let i=0;i<files.length;i++){
    if(!active())return null;
    const file=files[i];
    let path=directory&&file.webkitRelativePath?file.webkitRelativePath:file.name;
    if(directory&&file.webkitRelativePath&&path.includes('/')&&!path.startsWith('/')&&!path.startsWith('../')&&!path.startsWith('./'))path=path.slice(path.indexOf('/')+1);
    const size=file.size, eligibility=classifyPath(path,size);
    let skipReason=eligibility.eligible?null:eligibility.reason;
    if(!skipReason&&paths.has(eligibility.path))skipReason='duplicate';
    if(!skipReason&&count>=LIMITS.maxFiles)skipReason='file-limit';
    if(!skipReason&&size+bytes>LIMITS.maxTotalBytes)skipReason='total-limit';
    if(!skipReason){
      paths.add(eligibility.path);count++;bytes+=size;
      try{
        const data=new Uint8Array(await file.arrayBuffer());if(!active())return null;
        if(data.length!==size||data.includes(0))skipReason='binary';
        else{let text;try{text=new TextDecoder('utf-8',{fatal:true}).decode(data);}catch{skipReason='invalid-text';}
        if(!skipReason)results.push({path,text,size});}
      }catch{skipReason='unreadable';}
    }
    if(skipReason)skipped.push({skipReason});
    if(i%40===0){onProgress(i+1,files.length);await new Promise(r=>setTimeout(r,0));}
  }
  // Exclusions in large vendor trees cannot crowd in front of actual source.
  return active()?results.concat(skipped):null;
}
