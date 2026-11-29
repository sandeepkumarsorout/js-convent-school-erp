import { webcrypto } from 'node:crypto';
globalThis.crypto ??= webcrypto;
import worker from '../src/worker.js';
class DB {
 constructor(){this.users=[];this.data={};this.audit=[];}
 prepare(sql){let vals=[];const self=this;return {bind(...v){vals=v;return this;},async first(){if(sql.includes('COUNT(*)')&&sql.includes("role='admin'"))return {n:self.users.filter(x=>x.role==='admin'&&(!sql.includes('active=1')||x.active===1)).length};if(sql.startsWith('SELECT * FROM users WHERE username=?'))return self.users.find(x=>x.username===vals[0]&&x.active===1&&(!sql.includes("role='admin'")||x.role==='admin'))||null;if(sql.includes("SELECT data_json FROM app_data"))return self.data.dataset?{data_json:self.data.dataset}:null;return null;},async all(){return {results:[]};},async run(){if(sql.startsWith('INSERT INTO users')){self.users.push({id:vals[0],username:vals[1],role:vals[2],salt:vals[3],pin_hash:vals[4],active:1});return {success:true};}if(sql.startsWith('INSERT INTO app_data')){self.data.dataset=vals[0];return {success:true};}if(sql.startsWith('INSERT INTO audit_log')){self.audit.push(vals);return {success:true};}if(sql.startsWith('DELETE FROM users WHERE username=?')){self.users=self.users.filter(x=>x.username!==vals[0]);return {success:true};}return {success:true};}};}
 async batch(){return {success:true};}
}
const db=new DB(),env={DB:db,SESSION_SECRET:'test-secret-at-least-32-characters-long'};
async function call(path,method='GET',body=null,token=''){let r=await worker.fetch(new Request('https://test.example'+path,{method,headers:{...(body?{'Content-Type':'application/json'}:{}),...(token?{Authorization:'Bearer '+token}:{})},body:body?JSON.stringify(body):undefined}),env);return {status:r.status,body:await r.json()};}
function legacy(pin){let h=2166136261;for(const c of 'JSC-V6:'+pin){h^=c.charCodeAt(0);h=Math.imul(h,16777619);}return 'local-'+(h>>>0).toString(16)}
let x=await call('/api/status');if(!x.body||x.body.adminConfigured)throw Error('status');
x=await call('/api/admin/setup','POST',{username:'admin',pin:'1234'});if(x.status!==201)throw Error('setup '+JSON.stringify(x));
x=await call('/api/login','POST',{role:'admin',username:'admin',pin:'1234'});if(x.status!==200)throw Error('admin login');const admin=x.body.token;
const d={settings:{session:'2026-27'},students:[{_id:'s1',name:'Child',class:'I',mobile:'9999999999',familyId:'F1',status:'Active'}],fees:[],familyAccounts:[{familyId:'F1',mobile:'9999999999',monthlyFee:1000}],familyPayments:[],parentAccounts:[{mobile:'9999999999',guardian:'Parent',familyIds:['F1'],pinHash:legacy('2222')}],staff:[{_id:'t1',name:'Teacher',mobile:'8888888888',pinHash:legacy('3333'),assignedClasses:'I',subjects:'Math',status:'Active'}],classwork:[],leaveRequests:[],announcements:[],attendance:[],exams:[],timetable:[],transport:[],expenses:[],inventory:[],certificates:[]};
x=await call('/api/data','PUT',{data:d},admin);if(x.status!==200)throw Error('admin save '+JSON.stringify(x));
x=await call('/api/login','POST',{role:'parent',mobile:'9999999999',pin:'2222'});if(x.status!==200||x.body.data.students.length!==1)throw Error('parent login '+JSON.stringify(x));const parent=x.body.token;
const lv={_id:'l1',requesterType:'parent',studentId:'s1',parentMobile:'9999999999',from:'2026-12-01',to:'2026-12-01',reason:'test',status:'Pending'};
x=await call('/api/data','PUT',{data:{leaveRequests:[lv]}},parent);if(x.status!==200)throw Error('parent action '+JSON.stringify(x));
x=await call('/api/login','POST',{role:'staff',mobile:'8888888888',pin:'3333'});if(x.status!==200)throw Error('staff login '+JSON.stringify(x));const staff=x.body.token;
const cw={_id:'cw1',staffId:'t1',class:'I',subject:'Math',topic:'Test'};
x=await call('/api/data','PUT',{data:{classwork:[cw],leaveRequests:[]}},staff);if(x.status!==200)throw Error('staff action '+JSON.stringify(x));
x=await call('/api/data','PUT',{data:{students:[{_id:'intruder'}]}},parent);if(x.status!==200)throw Error('parent scoped update');
x=await call('/api/data','PUT',{data:{classwork:[{_id:'bad',staffId:'t1',class:'X',subject:'Math'}],leaveRequests:[]}},staff);if(x.status!==403)throw Error('staff assignment enforcement');
x=await call('/api/data','GET',null,admin);if(x.status!==200||x.body.data.leaveRequests.length!==1||x.body.data.classwork.length!==1||x.body.data.students[0]._id!=='s1')throw Error('admin verify '+JSON.stringify(x));
console.log('PASS: admin setup/login, dataset upload, parent login/leave request, staff login/CW upload, admin verification');
