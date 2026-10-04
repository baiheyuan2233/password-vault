const vm=require('node:vm');
const fs=require('node:fs');
const assert=require('node:assert/strict');
const source=fs.readFileSync(require('node:path').join(__dirname,'../web/sw.js'),'utf8');
function fixture(failInstall=false){
  const handlers={},deleted=[],used=[];
  const context={URL,Promise,self:{location:{origin:'https://fixture.local'},registration:{scope:'https://fixture.local/vault/'},addEventListener:(n,f)=>handlers[n]=f,skipWaiting:()=>Promise.resolve(),clients:{claim:()=>Promise.resolve()}},
    caches:{open:async(name)=>({addAll:async()=>{if(failInstall)throw new Error('missing release asset');},match:async(req)=>{used.push(name);return{name};}}),keys:async()=>['another-product-cache','pwvault-cache-v4.2.3','pwvault-cache-v4.3.0-1','pwvault-cache-v4.3.1-1','pwvault-cache-v4.3.2-1','pwvault-cache-v4.3.3-1'],delete:async(k)=>{deleted.push(k);return true;}},fetch:async()=>({network:true})};
  vm.runInNewContext(source,context);return{handlers,deleted,used};
}
(async()=>{
  let f=fixture(true),pending;f.handlers.install({waitUntil:p=>pending=p});await assert.rejects(pending,/missing release asset/);console.log('PASS incomplete release refuses installation');
  f=fixture();f.handlers.activate({waitUntil:p=>pending=p});await pending;assert.deepEqual(f.deleted,['pwvault-cache-v4.2.3','pwvault-cache-v4.3.0-1','pwvault-cache-v4.3.1-1','pwvault-cache-v4.3.2-1']);console.log('PASS activation preserves other application caches');
  let response;f.handlers.fetch({request:{method:'GET',url:'https://fixture.local/vault/ui.js'},respondWith:p=>response=p});assert.equal((await response).name,'pwvault-cache-v4.3.3-1');console.log('PASS offline uses matching complete release cache');
  for(const url of ['https://other.local/vault/app.js','https://fixture.local/other/app.js','https://fixture.local/vault/unknown.json','https://fixture.local/vault/app.js?version=mixed']){
    response=null;f.handlers.fetch({request:{method:'GET',url},respondWith:p=>response=p});assert.equal(response,null);
  }
  console.log('PASS unknown, external, different-scope, query resources bypass UI cache');console.log('4/4 service-worker checks passed');
})().catch(e=>{console.error(e);process.exitCode=1;});
