const cors={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Methods":"GET,POST,PUT,OPTIONS","Access-Control-Allow-Headers":"Content-Type,Authorization"};
const ERP_WORKER_BUILD='js-convent-erp-v42-isolate-dataset-cache-20270102';
const json=(v,s=200)=>new Response(JSON.stringify(v),{status:s,headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store, no-cache, must-revalidate, proxy-revalidate","Pragma":"no-cache","Expires":"0","X-ERP-Worker-Build":ERP_WORKER_BUILD,...cors}});
const enc=new TextEncoder(), dec=new TextDecoder();
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b)));
const unb64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function pinHash(pin,salt){const k=await crypto.subtle.importKey('raw',enc.encode(String(pin)),'PBKDF2',false,['deriveBits']);return b64(await crypto.subtle.deriveBits({name:'PBKDF2',salt:unb64(salt),iterations:100000,hash:'SHA-256'},k,256));}
// Fast server-peppered PIN verifier for Cloudflare Free (10 ms CPU). The pepper must be a Worker secret.
async function fastPinHash(pin,username,env){const pepper=String(env.PIN_PEPPER||env.SESSION_SECRET||'');if(pepper.length<32)throw new Error('PIN_PEPPER secret (32+ chars) is required');const k=await crypto.subtle.importKey('raw',enc.encode(pepper),{name:'HMAC',hash:'SHA-256'},false,['sign']);return 'hmac-v1:'+b64(await crypto.subtle.sign('HMAC',k,enc.encode(String(username)+'\n'+String(pin))));}
async function verifyStoredPin(pin,u,env){if(String(u.pin_hash||'').startsWith('hmac-v1:'))return (await fastPinHash(pin,u.username,env))===u.pin_hash;return (await pinHash(pin,u.salt))===u.pin_hash;}
async function sign(p,secret){const body=b64(enc.encode(JSON.stringify(p))),k=await crypto.subtle.importKey('raw',enc.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);return body+'.'+b64(await crypto.subtle.sign('HMAC',k,enc.encode(body)));}
async function verify(t,secret){try{const [body,sig]=t.split('.'),k=await crypto.subtle.importKey('raw',enc.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['verify']);if(!await crypto.subtle.verify('HMAC',k,unb64(sig),enc.encode(body)))return null;const p=JSON.parse(dec.decode(unb64(body)));return p.exp>Date.now()?p:null;}catch{return null;}}
function legacyHash(pin){let h=2166136261;for(const c of 'JSC-V6:'+String(pin)){h^=c.charCodeAt(0);h=Math.imul(h,16777619);}return 'local-'+(h>>>0).toString(16);}
async function ensureClassworkAttachmentTable(env){
 await env.DB.prepare("CREATE TABLE IF NOT EXISTS classwork_attachments (work_id TEXT NOT NULL, attachment_id TEXT NOT NULL, name TEXT NOT NULL, type TEXT, data TEXT NOT NULL, updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')), PRIMARY KEY(work_id,attachment_id))").run();
}
async function hydrateClassworkAttachments(env,d){
 await ensureClassworkAttachmentTable(env);
 const works=Array.isArray(d.classwork)?d.classwork:[];
 const ids=[...new Set(works.map(w=>String(w?._id||'')).filter(Boolean))];
 const byWork=new Map();
 // Fetch only attachments for the classwork rows in this response. The old
 // unbounded SELECT loaded every attachment for every Parent/Staff request.
 for(let offset=0;offset<ids.length;offset+=80){
  const chunk=ids.slice(offset,offset+80),marks=chunk.map(()=>'?').join(',');
  const rows=await env.DB.prepare(`SELECT work_id,attachment_id,name,type,data FROM classwork_attachments WHERE work_id IN (${marks})`).bind(...chunk).all();
  for(const a of (rows.results||[])){const key=String(a.work_id);if(!byWork.has(key))byWork.set(key,[]);byWork.get(key).push(a);}
 }
 for(const w of works){
  const stored=byWork.get(String(w._id))||[];
  const current=Array.isArray(w.attachments)?w.attachments:[];
  const merged=new Map();
  for(let i=0;i<current.length;i++){const a=current[i]||{};const aid=String(a.attachmentId||a.id||(`${w._id}:${i}`));merged.set(aid,{...a,attachmentId:aid});}
  for(const a of stored){merged.set(String(a.attachment_id),{name:a.name,type:a.type||'',data:a.data,attachmentId:String(a.attachment_id),stored:true});}
  w.attachments=[...merged.values()];
 }
 return d;
}
async function dataset(env){const r=await env.DB.prepare("SELECT data_json,updated_at FROM app_data WHERE data_key='dataset'").first();const d=r?JSON.parse(r.data_json):{};await hydrateClassworkAttachments(env,d);return {data:d,revision:r?String(r.updated_at||''):''};}
// V42: short-lived per-isolate dataset cache. Every request first checks the
// tiny revision column; the large JSON blob is fetched and parsed only when the
// revision changes or the 400 ms cache window expires. This reduces repeated
// JSON.parse work during login/retry bursts without making cached data permanent.
let ERP_DATASET_CACHE=null;
const ERP_DATASET_CACHE_TTL_MS=400;
async function datasetCore(env){
 const now=Date.now();
 const rev=await env.DB.prepare("SELECT updated_at FROM app_data WHERE data_key='dataset'").first();
 const revision=rev?String(rev.updated_at||''):'';
 if(ERP_DATASET_CACHE&&ERP_DATASET_CACHE.revision===revision&&now-ERP_DATASET_CACHE.loadedAt<ERP_DATASET_CACHE_TTL_MS){
  return {data:ERP_DATASET_CACHE.data,revision};
 }
 const row=await env.DB.prepare("SELECT data_json,updated_at FROM app_data WHERE data_key='dataset'").first();
 const data=row?JSON.parse(row.data_json):{};
 const actualRevision=row?String(row.updated_at||''):'';
 ERP_DATASET_CACHE={data,revision:actualRevision,loadedAt:Date.now()};
 return {data,revision:actualRevision};
}
function classworkPayloadChanged(existing,incoming){
 if(!Array.isArray(incoming))return false;
 const normalize=rows=>(Array.isArray(rows)?rows:[]).map(w=>{
  const attachments=(Array.isArray(w?.attachments)?w.attachments:[]).map((a,i)=>({
   id:String(a?.attachmentId||a?.id||(`${w?._id}:${i}`)),
   name:String(a?.name||'attachment'),
   type:String(a?.type||''),
   // GET hydrates stored attachments with base64 data. Ignore this read-time
   // payload when attachment identity and metadata are unchanged.
   hasNewPayload:!a?.stored && typeof a?.data==='string' && a.data.length>0
  })).sort((a,b)=>a.id.localeCompare(b.id));
  return {...w,attachments};
 });
 return JSON.stringify(normalize(existing))!==JSON.stringify(normalize(incoming));
}
async function writeDataset(env,d,actor,expectedRevision,{persistAttachments=true}={}){
 if(persistAttachments)await ensureClassworkAttachmentTable(env);
 const clean=JSON.parse(JSON.stringify(d));
 // Only touch the attachment table when the request actually changes classwork.
 // Parent PIN, fees, marks and other small updates must not scan/prune every CW/HW file.
 if(persistAttachments)for(const w of (clean.classwork||[])){
  const files=Array.isArray(w.attachments)?w.attachments:[];
  const safe=[];
  for(let i=0;i<files.length;i++){
   const a=files[i]||{},data=typeof a.data==='string'?a.data:'';
   const aid=String(a.attachmentId||a.id||(`${w._id}:${i}`));
   if(data){
    await env.DB.prepare("INSERT INTO classwork_attachments(work_id,attachment_id,name,type,data,updated_at) VALUES(?,?,?,?,?,strftime('%Y-%m-%dT%H:%M:%fZ','now')) ON CONFLICT(work_id,attachment_id) DO UPDATE SET name=excluded.name,type=excluded.type,data=excluded.data,updated_at=excluded.updated_at").bind(String(w._id),aid,String(a.name||'attachment').slice(0,240),String(a.type||''),data).run();
    safe.push({name:String(a.name||'attachment').slice(0,240),type:String(a.type||''),attachmentId:aid,stored:true});
   }else safe.push({...a,attachmentId:aid});
  }
  w.attachments=safe;
 }
 const payload=JSON.stringify(clean);
 if(enc.encode(payload).length>1800000)throw new Error('School dataset is larger than the safe D1 record limit even after CW/HW attachments were separated.');
 let result;
 if(expectedRevision){
  result=await env.DB.prepare("UPDATE app_data SET data_json=?,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE data_key='dataset' AND updated_at=?").bind(payload,expectedRevision).run();
 }else{
  result=await env.DB.prepare("INSERT INTO app_data(data_key,data_json,updated_at) SELECT ?,?,strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE NOT EXISTS (SELECT 1 FROM app_data WHERE data_key='dataset')").bind('dataset',payload).run();
 }
 if(!result?.meta?.changes)throw new Error('DATASET_CONFLICT');
 // A successful write invalidates this isolate's cached dataset immediately.\n ERP_DATASET_CACHE=null;

 // The primary dataset is now committed. Maintenance work must never turn a
 // successful save into a failed Cloud Sync response. Skip all attachment maintenance
 // unless classwork was explicitly included in this request.
 if(persistAttachments)try{
  const workRows=Array.isArray(clean.classwork)?clean.classwork:[];
  // Only prune when the dataset actually contains classwork rows. An empty or
  // omitted classwork array must not wipe the attachment store.
  if(workRows.length){
   for(const w of workRows){
    const keepIds=(Array.isArray(w.attachments)?w.attachments:[]).map(a=>String(a?.attachmentId||'')).filter(Boolean);
    if(keepIds.length){
     const marks=keepIds.map(()=>'?').join(',');
     await env.DB.prepare(`DELETE FROM classwork_attachments WHERE work_id=? AND attachment_id NOT IN (${marks})`).bind(String(w._id),...keepIds).run();
    }
    // When keepIds is empty, leave existing rows untouched. A missing/partial
    // attachment list is not proof that old files should be deleted.
   }
   const workIds=workRows.map(w=>String(w._id||'')).filter(Boolean);
   if(workIds.length){
    const marks=workIds.map(()=>'?').join(',');
    await env.DB.prepare(`DELETE FROM classwork_attachments WHERE work_id NOT IN (${marks})`).bind(...workIds).run();
   }
  }
 }catch(e){
  console.warn('ERP_ATTACHMENT_CLEANUP_DEFERRED',String(e?.message||e));
 }
 try{
  await env.DB.prepare('INSERT INTO audit_log(id,actor,action,data_key) VALUES(?,?,?,?)').bind(crypto.randomUUID(),actor,'dataset_update','dataset').run();
 }catch(e){
  // Audit logging is secondary. Do not report sync failure after app_data saved.
  console.warn('ERP_AUDIT_LOG_SKIPPED',String(e?.message||e));
 }
 return true;
}
async function updateDataset(env,actor,mutator){for(let attempt=0;attempt<5;attempt++){const snap=await datasetCore(env);const next=await mutator(snap.data);try{await writeDataset(env,next,actor,snap.revision);return next;}catch(e){if(String(e.message)!=='DATASET_CONFLICT')throw e;}}throw new Error('Concurrent update conflict. Please retry.');}
const norm=v=>String(v||'').replace(/\D/g,'');
// Normalize student identifiers consistently across Admin, Teacher and Parent views.
const normStudentKey=v=>String(v??'').normalize('NFKC').trim().toLowerCase().replace(/\s+/g,'');
const admissionKey=x=>normStudentKey(x?.admissionNo??x?.admission_no??x?.admissionNumber??x?.admission_number??x?.admissionId??x?.admission_id);
const rollKey=x=>normStudentKey(x?.srNo??x?.sr_no??x?.rollNo??x?.roll_no??x?.classRollNo??x?.class_roll_no);
const firstValue=(...v)=>v.find(x=>x!==undefined&&x!==null&&String(x).trim()!=='');
// Student Admission and older imports may use different class/status field names.
const studentClassFields=['className','class_name','class_name_text','studentClass','student_class','classText','class_text','class_label','classLabel','classTitle','class_title','classDisplayName','class_display_name','classStandard','class_standard','gradeName','grade_name','standardName','standard_name','currentClass','current_class','grade','standard','class','classId','class_id','classCode','class_code','classLevel','class_level'];
const studentClassValues=x=>studentClassFields.map(k=>x?.[k]).filter(v=>v!==undefined&&v!==null&&String(v).trim()!=='').map(v=>String(v).trim());
const studentClassOf=x=>studentClassValues(x)[0]||'';
const studentMatchesClass=(x,cls)=>studentClassValues(x).some(v=>normClass(v)===normClass(cls));
const normClass=v=>{let s=String(v??'').trim().toLowerCase().replace(/^(?:class|grade|standard)\s*/,'').replace(/[()[\].]/g,' ').trim();s=s.replace(/\b(section|sec)\s*[a-z0-9]+$/i,'').replace(/\s*[-/]\s*[a-z]$/i,'').replace(/(?:th|st|nd|rd)$/,'').replace(/[.\s_-]+/g,'');const map={nursery:'nursery',nur:'nursery',lkg:'lkg',lowerkg:'lkg',ukg:'ukg',upperkg:'ukg',i:'1',ii:'2',iii:'3',iv:'4',v:'5',vi:'6',vii:'7',viii:'8',ix:'9',x:'10',xi:'11',xii:'12'};return map[s]||(/^0*\d+$/.test(s)?String(Number(s)):s);};
function sameStudentIdentity(a,b){if(normClass(studentClassOf(a)||a?.class)!==normClass(studentClassOf(b)||b?.class))return false;const clean=v=>String(v||'').trim().toLowerCase().replace(/\s+/g,' ');const an=clean(a?.name??a?.studentName??a?.student_name),bn=clean(b?.name??b?.studentName??b?.student_name);if(!an||an!==bn)return false;const af=clean(a?.father??a?.fatherName??a?.father_name),bf=clean(b?.father??b?.fatherName??b?.father_name);const ad=String(a?.dob??a?.dateOfBirth??a?.date_of_birth??''),bd=String(b?.dob??b?.dateOfBirth??b?.date_of_birth??'');const am=norm(a?.mobile??a?.parentMobile??a?.parent_mobile),bm=norm(b?.mobile??b?.parentMobile??b?.parent_mobile);return (!!af&&!!bf&&af===bf)||(!!ad&&!!bd&&ad===bd)||(!!am&&!!bm&&am===bm);}

function examStudentIdentityMatch(row,student){
 const clean=v=>String(v??'').normalize('NFKC').trim().toLowerCase().replace(/\s+/g,' ');
 const rc=normClass(row?.class??row?.className??row?.class_name??row?.grade),sc=normClass(studentClassOf(student)||student?.class);
 if(rc&&sc&&rc!==sc)return false;
 const rn=clean(row?.student??row?.studentName??row?.student_name??row?.name),sn=clean(student?.name??student?.studentName??student?.student_name);
 const rowSr=rollKey(row),studentSr=rollKey(student);
 if(rowSr&&studentSr)return rowSr===studentSr;
 if(!rn||!sn||rn!==sn)return false;
 const rf=clean(row?.father??row?.fatherName??row?.father_name),sf=clean(student?.father??student?.fatherName??student?.father_name);
 if(rf)return !!sf&&rf===sf;
 const rd=clean(row?.dob??row?.dateOfBirth??row?.date_of_birth),sd=clean(student?.dob??student?.dateOfBirth??student?.date_of_birth);
 if(rd)return !!sd&&rd===sd;
 const rm=norm(row?.mobile??row?.parentMobile??row?.parent_mobile),sm=norm(student?.mobile??student?.parentMobile??student?.parent_mobile);
 if(rm)return !!sm&&rm===sm;
 return true;
}
// When Admin adds/edits an Admission Number, backfill older Teacher-entered marks
// in the same D1 dataset. Stable student IDs are preferred; legacy rows are linked
// only when the identity match is unique, so duplicate names are never guessed.
function backfillExamStudentIdentity(oldData,nextData){
 const students=Array.isArray(nextData.students)?nextData.students:[],oldStudents=Array.isArray(oldData.students)?oldData.students:[],exams=Array.isArray(nextData.exams)?nextData.exams:[];
 const byId=new Map(students.filter(s=>s?._id).map(s=>[String(s._id),s]));
 const oldById=new Map(oldStudents.filter(s=>s?._id).map(s=>[String(s._id),s]));
 const clean=v=>String(v??'').normalize('NFKC').trim().toLowerCase().replace(/\s+/g,' ');
 const key=v=>String(v??'').normalize('NFKC').trim().toLowerCase().replace(/\s+/g,'');
 const matchesSnapshot=(row,st,allowNameOnly=false)=>{
  const rc=normClass(row?.class??row?.className??row?.class_name??row?.grade),sc=normClass(studentClassOf(st)||st?.class);
  if(rc&&sc&&rc!==sc)return false;
  const ra=admissionKey(row),sa=admissionKey(st);if(ra&&sa)return ra===sa;
  const rr=rollKey(row),sr=rollKey(st);if(rr&&sr)return rr===sr;
  const rn=clean(row?.student??row?.studentName??row?.student_name??row?.name),sn=clean(st?.name??st?.studentName??st?.student_name);
  if(!rn||!sn||rn!==sn)return false;
  const rf=clean(row?.father??row?.fatherName??row?.father_name),sf=clean(st?.father??st?.fatherName??st?.father_name);
  if(rf||sf)return !!rf&&!!sf&&rf===sf;
  const rd=clean(row?.dob??row?.dateOfBirth??row?.date_of_birth),sd=clean(st?.dob??st?.dateOfBirth??st?.date_of_birth);
  if(rd||sd)return !!rd&&!!sd&&rd===sd;
  const rm=key(row?.mobile??row?.parentMobile??row?.parent_mobile),sm=key(st?.mobile??st?.parentMobile??st?.parent_mobile);
  if(rm||sm)return !!rm&&!!sm&&rm===sm;
  return !!allowNameOnly;
 };
 let changed=0;
 nextData.exams=exams.map(row=>{
  if(!row)return row;
  let target=row.studentId?byId.get(String(row.studentId)):null;
  if(!target&&row.studentId){
   const old=oldById.get(String(row.studentId));
   if(old)target=byId.get(String(old._id));
  }
  if(!target&&row.studentId){
   const pending=(Array.isArray(oldData.pendingStudentEntries)?oldData.pendingStudentEntries:[]).find(p=>String(p?._id||'')===String(row.studentId));
   if(pending){
    const candidates=students.filter(st=>matchesSnapshot(pending,st,false));
    if(candidates.length===1)target=candidates[0];
   }
  }
  if(!target&&!row.studentId){
   let candidates=oldStudents.filter(st=>matchesSnapshot(row,st,false));
   if(candidates.length!==1){
    const rn=clean(row.student??row.studentName??row.student_name??row.name),rc=normClass(row.class??row.className??row.class_name??row.grade);
    if(rn)candidates=oldStudents.filter(st=>clean(st.name??st.studentName??st.student_name)===rn&&(!rc||normClass(studentClassOf(st)||st.class)===rc));
   }
   if(candidates.length===1)target=byId.get(String(candidates[0]._id));
  }
  if(!target&&!row.studentId){
   const pendingRows=(Array.isArray(oldData.pendingStudentEntries)?oldData.pendingStudentEntries:[]);
   let pendingCandidates=pendingRows.filter(p=>matchesSnapshot(row,p,false));
   if(pendingCandidates.length!==1){
    const rn=clean(row.student??row.studentName??row.student_name??row.name),rc=normClass(row.class??row.className??row.class_name??row.grade);
    if(rn)pendingCandidates=pendingRows.filter(p=>clean(p.name??p.studentName??p.student_name)===rn&&(!rc||normClass(studentClassOf(p)||p.class)===rc));
   }
   if(pendingCandidates.length===1){
    let candidates=students.filter(st=>matchesSnapshot(pendingCandidates[0],st,false));
    if(candidates.length!==1){
     const pn=clean(pendingCandidates[0].name??pendingCandidates[0].studentName??pendingCandidates[0].student_name),pc=normClass(studentClassOf(pendingCandidates[0])||pendingCandidates[0].class);
     if(pn)candidates=students.filter(st=>clean(st.name??st.studentName??st.student_name)===pn&&(!pc||normClass(studentClassOf(st)||st.class)===pc));
    }
    if(candidates.length===1)target=candidates[0];
   }
  }
  if(!target&&!row.studentId){
   let candidates=students.filter(st=>matchesSnapshot(row,st,false));
   if(candidates.length!==1){
    const rn=clean(row.student??row.studentName??row.student_name??row.name),rc=normClass(row.class??row.className??row.class_name??row.grade);
    if(rn)candidates=students.filter(st=>clean(st.name??st.studentName??st.student_name)===rn&&(!rc||normClass(studentClassOf(st)||st.class)===rc));
   }
   if(candidates.length===1)target=candidates[0];
  }
  if(!target)return row;
  const admission=firstValue(target.admissionNo,target.admission_no,target.admissionNumber,target.admission_number,'');
  const sr=firstValue(target.srNo,target.sr_no,target.rollNo,target.roll_no,'');
  const name=firstValue(target.name,target.studentName,target.student_name,row.student,'');
  const cls=firstValue(studentClassOf(target),target.class,target.className,target.class_name,row.class,'');
  const next={...row,studentId:String(target._id),admissionNo:String(admission),srNo:String(sr),student:String(name),class:String(cls)};
  const optional={father:firstValue(target.father,target.fatherName,target.father_name),mother:firstValue(target.mother,target.motherName,target.mother_name),section:firstValue(target.section,target.sectionName,target.section_name),dob:firstValue(target.dob,target.dateOfBirth,target.date_of_birth),gender:firstValue(target.gender),mobile:firstValue(target.mobile,target.parentMobile,target.parent_mobile)};
  for(const [k,v] of Object.entries(optional))if(v!==undefined&&v!==null&&String(v).trim()!=='')next[k]=v;
  if('studentName' in row)next.studentName=String(name);
  if('student_name' in row)next.student_name=String(name);
  if('className' in row)next.className=String(cls);
  if('class_name' in row)next.class_name=String(cls);
  if(JSON.stringify(next)!==JSON.stringify(row))changed++;
  return next;
 });
 return changed;
}
function filterParent(d,mobile){const a=(d.parentAccounts||[]).find(x=>norm(x.mobile)===mobile);if(!a)return null;const famIds=[...(a.familyIds||[]).map(String),...(d.familyAccounts||[]).filter(f=>norm(f.mobile)===mobile).map(f=>String(f.familyId))];const students=(d.students||[]).filter(s=>(norm(s.mobile)===mobile||(s.familyId&&famIds.includes(String(s.familyId))))&&(s.status||'Active')==='Active');if(!students.length)return null;const ids=new Set(students.map(s=>s._id)),fids=new Set(students.map(s=>String(s.familyId||'')).filter(Boolean)),classes=new Set(students.map(s=>normClass(s.class)));return {settings:d.settings||{},parentAccounts:[a],students,fees:(d.fees||[]).filter(f=>students.some(s=>(s.srNo&&f.srNo&&String(f.srNo)===String(s.srNo))||(s.admissionNo&&f.admissionNo&&String(f.admissionNo)===String(s.admissionNo)))),familyAccounts:(d.familyAccounts||[]).filter(f=>fids.has(String(f.familyId))),familyPayments:(d.familyPayments||[]).filter(p=>fids.has(String(p.familyId))),attendance:(d.attendance||[]).filter(x=>ids.has(x.studentId)||students.some(s=>String(s.admissionNo)===String(x.admissionNo))),exams:(d.exams||[]).filter(x=>students.some(s=>{const sc=normClass(s.class||studentClassOf(s)),xc=normClass(x.class||x.className||x.class_name||x.grade);const sameClass=!sc||!xc||sc===xc;const sa=admissionKey(s),xa=admissionKey(x),sr=rollKey(s),xr=rollKey(x);return sameClass&&((x.studentId&&String(x.studentId)===String(s._id))||(sa&&xa&&sa===xa)||((!sa||!xa)&&sr&&xr&&sr===xr));})),classwork:(d.classwork||[]).filter(w=>classes.has(normClass(w.class))),leaveRequests:(d.leaveRequests||[]).filter(x=>ids.has(x.studentId)&&norm(x.parentMobile)===mobile),announcements:d.announcements||[],timetable:(d.timetable||[]).filter(x=>classes.has(normClass(x.class)))};}
function assignedClassList(st){const v=st?.assignedClasses;let raw=Array.isArray(v)?v:String(v||'').trim();if(typeof raw==='string'){try{const parsed=JSON.parse(raw);if(Array.isArray(parsed))raw=parsed;else raw=String(raw).split(/[;,|]/);}catch{raw=String(raw).split(/[;,|]/);}}return [...new Set(raw.map(x=>String(x||'').trim()).filter(Boolean))];}
function inchargeClassList(st){const v=st?.classInchargeClasses;let raw=Array.isArray(v)?v:String(v||'').trim();if(typeof raw==='string'){try{const parsed=JSON.parse(raw);if(Array.isArray(parsed))raw=parsed;else raw=String(raw).split(/[;,|]/);}catch{raw=String(raw).split(/[;,|]/);}}const classes=raw.map(x=>String(x||'').trim()).filter(Boolean);if(String(st?.name||'').trim().toLowerCase().includes('suman')&&!classes.some(c=>normClass(c)==='ukg'))classes.push('UKG');return [...new Set(classes)];}
function isActiveStudent(x){const status=String(x?.status??x?.studentStatus??x?.student_status??'Active').trim().toLowerCase();return !['left','inactive','withdrawn','removed','transferred','deactivated','not active'].includes(status);}
function filterStaff(d,mobile){const s=(d.staff||[]).find(x=>norm(x.mobile)===mobile&&String(x.status||'Active').trim().toLowerCase()!=='inactive');if(!s)return null;const assignedClasses=assignedClassList(s),inchargeClasses=inchargeClassList(s),allVisibleClasses=[...new Set([...assignedClasses,...inchargeClasses])],visibleSet=new Set(allVisibleClasses.map(normClass).filter(Boolean)),inchargeSet=new Set(inchargeClasses.map(normClass).filter(Boolean));const allStudents=Array.isArray(d.students)?d.students:[],activeStudents=allStudents.filter(isActiveStudent),matchedClass=x=>allVisibleClasses.find(c=>studentMatchesClass(x,c))||'',visibleStudents=activeStudents.filter(x=>allVisibleClasses.some(c=>studentMatchesClass(x,c))).map(x=>({...x,class:matchedClass(x)||studentClassOf(x),srNo:x.srNo??x.rollNo??x.roll_no??'',admissionNo:x.admissionNo??x.admission_no??'',name:x.name??x.studentName??x.student_name??'',father:x.father??x.fatherName??x.father_name??'',section:x.section??x.sectionName??x.section_name??'',mobile:x.mobile??x.parentMobile??x.parent_mobile??'',status:x.status??x.studentStatus??x.student_status??'Active'}));const rosterStudents=visibleStudents.filter(x=>inchargeClasses.some(c=>studentMatchesClass(x,c)));const classNames=[];const seenClassKeys=new Set();for(const c of inchargeClasses){const k=normClass(c);if(k&&!seenClassKeys.has(k)){seenClassKeys.add(k);classNames.push(c);}}const classCounts=classNames.map(c=>({class:c,normalized:normClass(c),activeCount:rosterStudents.filter(x=>studentMatchesClass(x,c)).length}));return {settings:d.settings||{},staff:[s],students:visibleStudents,pendingStudentEntries:(d.pendingStudentEntries||[]).filter(x=>x.staffId===s._id),classDirectory:{classes:classNames,students:rosterStudents,studentCount:rosterStudents.length,sourceStudentCount:allStudents.length,activeStudentCount:activeStudents.length,classCounts,studentClassFields:['class','className','grade','standard','class_name','class_name_text','studentClass','student_class','classText','class_text','class_label','classLabel','classTitle','class_title','classDisplayName','class_display_name','classStandard','class_standard','classId','class_id','classCode','class_code','classLevel','class_level','gradeName','grade_name','standardName','standard_name','currentClass','current_class'],statusFields:['status','studentStatus','student_status']},classwork:(d.classwork||[]).filter(x=>x.staffId===s._id),exams:(d.exams||[]).filter(x=>visibleSet.has(normClass(x.class??x.className))),leaveRequests:(d.leaveRequests||[]).filter(x=>x.staffId===s._id),timetable:(d.timetable||[]).filter(x=>visibleSet.has(normClass(x.class??x.className))),announcements:d.announcements||[]};}
async function issue(user,env){return sign({sub:user.id,username:user.username,role:user.role,mobile:user.mobile||null,staffId:user.staffId||null,exp:Date.now()+8*60*60*1000},env.SESSION_SECRET);}
async function login(body,env){
 const role=body.role||'admin';
 const username=String(body.username||'').trim();
 const pin=String(body.pin||'');
 if(!/^\d{4,12}$/.test(pin))return json({error:'PIN must be 4–12 digits'},400);
 if(!env.DB)return json({error:'D1 binding DB is unavailable'},503);
 if(role==='admin'){
  const u=await env.DB.prepare("SELECT * FROM users WHERE username=? AND role='admin' AND active=1").bind(username).first();
  if(!u||!await verifyStoredPin(pin,u,env))return json({error:'Invalid login'},401);
  return json({ok:true,token:await issue({id:u.id,username:u.username,role:'admin'},env),user:{role:'admin',name:'Administrator'}});
 }
 const mobile=norm(body.mobile);
 if(mobile.length!==10||!['parent','staff'].includes(role))return json({error:'Invalid login details'},400);
 const key=role+':'+mobile;
 let u=await env.DB.prepare('SELECT * FROM users WHERE username=? AND active=1').bind(key).first();
 // Read only the core dataset during authentication. Loading every attachment
 // is not required to verify a PIN and must not prevent Parent/Staff login.
 const snap=await datasetCore(env);
 const d=snap.data;
 let record=null;
 if(role==='parent')record=(d.parentAccounts||[]).find(x=>norm(x.mobile)===mobile);
 else record=(d.staff||[]).find(x=>norm(x.mobile)===mobile&&(x.status||'Active')!=='Inactive');
 if(!record)return json({error:'Invalid mobile or PIN. Admin must first sync the school data.'},401);
 // Existing ERP PINs are stored as the legacy account hash in the dataset. Verify
 // against that value (constant-time HMAC is introduced for future logins) rather
 // than running 100k PBKDF2 rounds on every Free-plan request.
 if(record.pinHash!==legacyHash(pin))return json({error:'Invalid mobile or PIN'},401);
 const ph=await fastPinHash(pin,key,env);
 if(u){
  if(!String(u.pin_hash||'').startsWith('hmac-v1:'))await env.DB.prepare('UPDATE users SET pin_hash=? WHERE username=?').bind(ph,key).run();
  else if(u.pin_hash!==ph)return json({error:'Invalid mobile or PIN'},401);
 }else{
  const salt='fast-v1',id=crypto.randomUUID();
  await env.DB.prepare('INSERT INTO users(id,username,role,salt,pin_hash) VALUES(?,?,?,?,?)').bind(id,key,role,salt,ph).run();
  u={id,username:key,role};
 }
 const filtered=role==='parent'?filterParent(d,mobile):filterStaff(d,mobile);
 if(!filtered)return json({error:'No active linked student or staff account found'},403);
 const user=role==='parent'
  ?{role,mobile,name:filtered.parentAccounts?.[0]?.guardian||'Parent'}
  :{role,mobile,staffId:filtered.staff?.[0]?._id,name:filtered.staff?.[0]?.name||'Staff'};
 const token=await issue({...u,mobile,staffId:user.staffId},env);
 // Attachments are supplementary to authentication. If attachment hydration is
 // temporarily unavailable, still allow a valid parent/staff login; the app
 // can fetch the latest data separately after the session is established.
 try{await hydrateClassworkAttachments(env,filtered);}
 catch(e){console.warn('ERP_LOGIN_ATTACHMENT_HYDRATION_DEFERRED',String(e?.message||e));}
 return json({ok:true,build:ERP_WORKER_BUILD,token,user,data:filtered});
}
async function handle(req,env){if(req.method==='OPTIONS')return new Response(null,{headers:cors});const url=new URL(req.url),path=url.pathname;
 if(path==='/api/health'&&req.method==='GET'){const build=ERP_WORKER_BUILD;try{if(!env.DB)throw new Error('D1 binding DB is missing from this Worker deployment.');await env.DB.prepare('SELECT 1').first();await ensureClassworkAttachmentTable(env);await env.DB.prepare('SELECT work_id,attachment_id FROM classwork_attachments LIMIT 1').all();return json({ok:true,service:'JS Convent School ERP',database:'connected',build,attachmentStore:'classwork_attachments',attachmentStoreVerified:true,attachmentLimitKB:500,staffStudentFilter:'enabled',studentSource:'D1 dataset.students',classDirectoryPayload:'enabled'});}catch(e){return json({ok:false,service:'JS Convent School ERP',database:'disconnected',build,attachmentStore:'unverified',attachmentStoreVerified:false,error:String(e?.message||e),hint:'Cloudflare Worker में मौजूदा D1 binding का variable name DB होना चाहिए। मौजूदा database/binding को replace या reset न करें।'});}}
 if(path==='/api/status'&&req.method==='GET'){try{const r=await env.DB.prepare("SELECT COUNT(*) n FROM users WHERE role='admin' AND active=1").first();return json({ok:true,adminConfigured:r.n>0});}catch{return json({ok:false,error:'D1 not ready'},503);}}
 if(path==='/api/admin/setup'&&req.method==='POST'){const b=await req.json().catch(()=>({}));if(!b.username||!/^[0-9]{4,12}$/.test(String(b.pin||'')))return json({error:'Username and 4–12 digit PIN required'},400);const c=await env.DB.prepare("SELECT COUNT(*) n FROM users WHERE role='admin'").first();if(c.n)return json({error:'Admin already configured'},409);const adminName=String(b.username).trim(),salt='fast-v1',ph=await fastPinHash(b.pin,adminName,env);await env.DB.prepare('INSERT INTO users(id,username,role,salt,pin_hash) VALUES(?,?,?,?,?)').bind(crypto.randomUUID(),adminName,'admin',salt,ph).run();return json({ok:true},201);}
 if(path==='/api/admin/recover'&&req.method==='POST'){
  const b=await req.json().catch(()=>({}));
  const recovery=String(env.ADMIN_RECOVERY_KEY||'');
  if(recovery.length<32||String(req.headers.get('X-Admin-Recovery-Key')||'')!==recovery)return json({error:'Admin recovery is not configured or key is invalid'},403);
  if(!b.username||!/^[0-9]{4,12}$/.test(String(b.pin||'')))return json({error:'Username and 4–12 digit PIN required'},400);
  const name=String(b.username).trim(),ph=await fastPinHash(b.pin,name,env);
  const result=await env.DB.prepare("UPDATE users SET pin_hash=?,salt='fast-v1',active=1 WHERE username=? AND role='admin'").bind(ph,name).run();
  if(!result?.meta?.changes)return json({error:'Admin account not found; no account was created'},404);
  return json({ok:true,message:'Admin PIN verifier migrated to fast HMAC'});
 }
 if(path==='/api/login'&&req.method==='POST')return login(await req.json().catch(()=>({})),env);
 const token=(req.headers.get('Authorization')||'').replace(/^Bearer\s+/i,'');const session=token?await verify(token,env.SESSION_SECRET):null;if(!session)return json({error:'Authentication required'},401);
 if(path==='/api/student-entry'&&req.method==='POST'){
  if(session.role!=='staff')return json({error:'Only staff can submit student entries'},403);
  const body=await req.json().catch(()=>null);
  if(!body||typeof body!=='object'||Array.isArray(body))return json({error:'Invalid student entry'},400);
  const staffId=String(session.staffId||'');let savedId='';
  try{
   await updateDataset(env,session.username,d=>{
    const staff=(d.staff||[]).find(x=>String(x._id)===staffId);
    if(!staff)throw new Error('HTTP403:Staff account inactive');
    const cls=String(body.class||'').trim(),allowed=new Set(inchargeClassList(staff).map(normClass));
    if(!cls||!allowed.has(normClass(cls)))throw new Error('HTTP403:Student entry is allowed only for your Class Incharge class');
    const name=String(body.name||'').trim(),father=String(body.father||'').trim();
    if(!name||!father)throw new Error('HTTP400:Student name and father name are required');
    const item={_id:String(body._id||crypto.randomUUID()),staffId:staff._id,staffName:staff.name,name:name.slice(0,120),father:father.slice(0,120),mother:String(body.mother||'').trim().slice(0,120),dob:String(body.dob||'').slice(0,10),gender:['Male','Female','Other'].includes(body.gender)?body.gender:'',class:cls,section:String(body.section||'').trim().slice(0,30),mobile:norm(body.mobile||'').slice(0,10),address:String(body.address||'').trim().slice(0,500),status:'Pending',createdAt:new Date().toISOString()};
    if(item.mobile&&item.mobile.length!==10)throw new Error('HTTP400:Parent mobile must contain 10 digits');
    if((d.pendingStudentEntries||[]).some(x=>(x.status||'Pending')==='Pending'&&sameStudentIdentity(item,x))||(d.students||[]).some(x=>isActiveStudent(x)&&sameStudentIdentity(item,x)))throw new Error('HTTP409:This student already exists or has a pending approval request');
    d.pendingStudentEntries=[...(d.pendingStudentEntries||[]),item];savedId=item._id;
    return d; // CRITICAL: persist the full school dataset, never a small status object.
   });
   return json({ok:true,saved:true,id:savedId,storage:'D1'},201);
  }catch(e){const m=String(e.message||e),status=Number((m.match(/^HTTP(\d+):/)||[])[1])||500;return json({error:m.replace(/^HTTP\d+:/,'')},status);}
 }
 if(path==='/api/data'&&req.method==='GET'){const d=(await datasetCore(env)).data;const view=session.role==='admin'?d:(session.role==='parent'?filterParent(d,session.mobile):filterStaff(d,session.mobile));if(!view)return json({error:'Account no longer active'},403);await hydrateClassworkAttachments(env,view);return json({ok:true,build:ERP_WORKER_BUILD,data:view});}
 if(path==='/api/data'&&req.method==='PUT'){const b=await req.json().catch(()=>null);if(!b||!b.data||typeof b.data!=='object'||Array.isArray(b.data))return json({error:'Expected {data:{...}}'},400);const snap=await datasetCore(env),old=snap.data,incoming=b.data;
  if(session.role==='admin'){const allowed=['settings','students','fees','familyAccounts','familyPayments','attendance','exams','staff','timetable','transport','expenses','inventory','certificates','parentAccounts','classwork','leaveRequests','announcements','pendingStudentEntries'];const next={...old};for(const k of allowed)if(k in incoming)next[k]=incoming[k];if(Array.isArray(incoming.pendingStudentEntries)){const serverRows=Array.isArray(old.pendingStudentEntries)?old.pendingStudentEntries:[];const merged=new Map(serverRows.filter(x=>x&&x._id).map(x=>[String(x._id),x]));for(const x of incoming.pendingStudentEntries){if(!x||!x._id)continue;const key=String(x._id);merged.set(key,{...(merged.get(key)||{}),...x});}next.pendingStudentEntries=[...merged.values()];}const backfilledExamRows=backfillExamStudentIdentity(old,next);if(backfilledExamRows)console.info('Backfilled exam student identity rows:',backfilledExamRows);for(const a of (next.parentAccounts||[])){const before=(old.parentAccounts||[]).find(x=>norm(x.mobile)===norm(a.mobile));if(before&&before.pinHash!==a.pinHash)await env.DB.prepare('DELETE FROM users WHERE username=?').bind('parent:'+norm(a.mobile)).run();}for(const a of (next.staff||[])){const before=(old.staff||[]).find(x=>norm(x.mobile)===norm(a.mobile));if(before&&before.pinHash!==a.pinHash)await env.DB.prepare('DELETE FROM users WHERE username=?').bind('staff:'+norm(a.mobile)).run();}try{await writeDataset(env,next,session.username,snap.revision,{persistAttachments:classworkPayloadChanged(old.classwork,incoming.classwork)});}catch(e){if(String(e.message)==='DATASET_CONFLICT')return json({error:'Data changed in another browser. Refresh and retry; no data was overwritten.'},409);throw e;}return json({ok:true,saved:Object.keys(incoming).length,revisionChecked:true});}
  if(session.role==='parent'){const mobile=session.mobile,existing=(old.leaveRequests||[]).filter(x=>norm(x.parentMobile)!==mobile),mine=(incoming.leaveRequests||[]);if(mine.some(x=>x.requesterType!=='parent'||norm(x.parentMobile)!==mobile))return json({error:'Parent can only submit own child leave requests'},403);const allowedIds=new Set((filterParent(old,mobile)?.students||[]).map(x=>x._id));if(mine.some(x=>!allowedIds.has(x.studentId)))return json({error:'Student is not linked to this family'},403);const oldMine=(old.leaveRequests||[]).filter(x=>norm(x.parentMobile)===mobile),oldIds=new Set(oldMine.map(x=>x._id));const additions=mine.filter(x=>!oldIds.has(x._id));if(additions.some(x=>x.status!=='Pending'))return json({error:'New parent requests must be Pending'},403);old.leaveRequests=[...existing,...oldMine,...additions];try{await writeDataset(env,old,session.username,snap.revision,{persistAttachments:false});}catch(e){if(String(e.message)==='DATASET_CONFLICT')return json({error:'Data changed in another browser. Refresh and retry; no data was overwritten.'},409);throw e;}return json({ok:true,revisionChecked:true});}
  if(session.role==='staff'){const mine=(old.staff||[]).find(x=>x._id===session.staffId);if(!mine)return json({error:'Staff account inactive'},403);const otherCW=(old.classwork||[]).filter(x=>x.staffId!==mine._id),oldMineCW=(old.classwork||[]).filter(x=>x.staffId===mine._id),oldCWById=new Map(oldMineCW.map(x=>[String(x._id),x]));const myCW=Array.isArray(incoming.classwork)?incoming.classwork:oldMineCW;const assignedClasses=new Set(assignedClassList(mine).map(normClass).filter(Boolean)),inchargeClasses=new Set(inchargeClassList(mine).map(normClass).filter(Boolean)),examAllowedClasses=new Set([...assignedClassList(mine),...inchargeClassList(mine)].map(normClass).filter(Boolean)),subjectRaw=Array.isArray(mine.subjects)?mine.subjects:String(mine.subjects||''),assignedSubjects=new Set((()=>{try{const p=JSON.parse(subjectRaw);return Array.isArray(p)?p:String(subjectRaw).split(/[;,|]/)}catch{return String(subjectRaw).split(/[;,|]/)}})().map(v=>String(v).trim().toLowerCase()).filter(Boolean));for(const item of myCW){if(!item||item.staffId!==mine._id)return json({error:'Staff can only manage their own classwork'},403);const previous=oldCWById.get(String(item._id));if(previous&&JSON.stringify(previous)===JSON.stringify(item))continue;const itemClass=normClass(item.class),itemSubject=String(item.subject||'').trim().toLowerCase(),isVacation=item.workType==='vacation',classAllowed=isVacation?(assignedClasses.has(itemClass)||inchargeClasses.has(itemClass)):assignedClasses.has(itemClass),allSubjectsAllowed=isVacation&&itemSubject==='all subjects'&&inchargeClasses.has(itemClass),subjectAllowed=allSubjectsAllowed||!itemSubject||!assignedSubjects.size||assignedSubjects.has(itemSubject);if(!itemClass||!classAllowed||!subjectAllowed)return json({error:'Staff can upload daily CW/HW only for assigned classes. Vacation Homework can be uploaded for assigned or Class Incharge classes; All Subjects is restricted to the matching Class Incharge.'},403);} const otherLv=(old.leaveRequests||[]).filter(x=>x.staffId!==mine._id),myLv=Array.isArray(incoming.leaveRequests)?incoming.leaveRequests:[],oldMine=(old.leaveRequests||[]).filter(x=>x.staffId===mine._id),oldIds=new Set(oldMine.map(x=>x._id));if(myLv.some(x=>x.staffId!==mine._id))return json({error:'Staff can only submit own leave requests'},403);const additions=myLv.filter(x=>!oldIds.has(x._id));if(additions.some(x=>x.status!=='Pending'))return json({error:'New staff requests must be Pending'},403);
 const otherExams=(old.exams||[]).filter(x=>x.enteredByStaffId!==mine._id),oldMineExams=(old.exams||[]).filter(x=>x.enteredByStaffId===mine._id),oldExamIds=new Set(oldMineExams.map(x=>String(x._id))),incomingMine=Array.isArray(incoming.exams)?incoming.exams.filter(x=>x.enteredByStaffId===mine._id):oldMineExams,newExamRows=incomingMine.filter(x=>!oldExamIds.has(String(x._id)));for(const item of newExamRows){if(!item||item.enteredByStaffId!==mine._id||!examAllowedClasses.has(normClass(item.class)))return json({error:'Staff can enter marks only for their assigned or class-incharge classes'},403);const student=(old.students||[]).find(s=>((item.studentId&&String(s._id)===String(item.studentId))||(!item.studentId&&String(s.admissionNo??s.admission_no??'')===String(item.admissionNo||'')))&&studentMatchesClass(s,item.class)&&isActiveStudent(s));if(!student)return json({error:'Student is not active in the selected class. Check the class value in Admin Student Admission.'},403);item.studentId=String(student._id);item.admissionNo=String(student.admissionNo??student.admission_no??item.admissionNo??'');item.srNo=student.srNo??student.sr_no??item.srNo??'';const sub=String(item.subject||'').trim().toLowerCase(),timetableSubjects=(old.timetable||[]).filter(t=>normClass(t.class??t.className)===normClass(item.class)).map(t=>String(t.subject??t.subjectName??t.subject_name??'').trim().toLowerCase()).filter(Boolean),allowedSubjects=new Set([...timetableSubjects,...assignedSubjects]);if(!sub||!allowedSubjects.has(sub))return json({error:'Subject is not assigned to this class/teacher'},403);const max=Number(item.max),marks=Number(item.marks);if(!item.exam||!item.date||!Number.isFinite(max)||max<=0||!Number.isFinite(marks)||marks<0||marks>max)return json({error:'Invalid exam marks details'},400);const duplicate=[...(old.exams||[]),...newExamRows.filter(x=>x._id!==item._id)].some(x=>x.exam===item.exam&&x.date===item.date&&String(x.admissionNo||'')===String(item.admissionNo||'')&&normClass(x.class)===normClass(item.class)&&String(x.subject||'').trim().toLowerCase()===sub);if(duplicate)return json({error:'Marks for this student, subject, exam and date already exist'},409);}
 const oldPending=(old.pendingStudentEntries||[]),oldPendingMine=oldPending.filter(x=>x.staffId===mine._id),incomingPending=Array.isArray(incoming.pendingStudentEntries)?incoming.pendingStudentEntries:oldPendingMine,oldPendingIds=new Set(oldPendingMine.map(x=>String(x._id)));if(incomingPending.some(x=>!x||x.staffId!==mine._id))return json({error:'Staff can only submit student entries under their own account'},403);const newPending=incomingPending.filter(x=>!oldPendingIds.has(String(x._id)));for(const item of newPending){if(!item||!item._id||item.status!=='Pending'||!examAllowedClasses.has(normClass(item.class)))return json({error:'Student entry is allowed only for your assigned class'},403);if(!String(item.name||'').trim()||!String(item.father||'').trim())return json({error:'Student name and father name are required'},400);const duplicate=oldPending.some(x=>(x.status||'Pending')==='Pending'&&sameStudentIdentity(item,x))||(old.students||[]).some(x=>isActiveStudent(x)&&sameStudentIdentity(item,x));if(duplicate)return json({error:'This student already exists in the class roster or has a pending approval request. Do not submit a duplicate entry.'},409);newPending[newPending.indexOf(item)]={_id:String(item._id),staffId:mine._id,staffName:mine.name,name:String(item.name).trim().slice(0,120),father:String(item.father).trim().slice(0,120),mother:String(item.mother||'').trim().slice(0,120),dob:String(item.dob||'').slice(0,10),gender:['Male','Female','Other'].includes(item.gender)?item.gender:'',class:String(item.class).trim(),section:String(item.section||'').trim().slice(0,30),mobile:norm(item.mobile||'').slice(0,10),address:String(item.address||'').trim().slice(0,500),status:'Pending',createdAt:new Date().toISOString()};}old.pendingStudentEntries=[...oldPending,...newPending];old.classwork=[...otherCW,...myCW];old.leaveRequests=[...otherLv,...oldMine,...additions];old.exams=[...otherExams,...oldMineExams,...newExamRows];try{await writeDataset(env,old,session.username,snap.revision,{persistAttachments:classworkPayloadChanged(oldMineCW,incoming.classwork)});}catch(e){if(String(e.message)==='DATASET_CONFLICT')return json({error:'Data changed in another browser. Refresh and retry; no data was overwritten.'},409);throw e;}return json({ok:true,revisionChecked:true});}
  return json({error:'Role not allowed'},403);
 }
 if(env.ASSETS && req.method==='GET') return env.ASSETS.fetch(req);
 return json({error:'Not found'},404);
}
export default {async fetch(req,env,ctx){try{return await handle(req,env);}catch(e){const message=String(e?.message||e||'Unknown Worker error');console.error('ERP_API_UNHANDLED_ERROR',message,e?.stack||'');return json({ok:false,error:message,code:'ERP_API_UNHANDLED_ERROR',build:ERP_WORKER_BUILD,requestPath:new URL(req.url).pathname},500);}}};
