const {createApp,entry,initialize,STORE,SNAP}=require('./app-harness.cjs');
const assert=require('assert/strict');
const cryptoGate=require('./crypto-gate.cjs');
const delay=()=>new Promise(r=>setTimeout(r,100));
const tests=[];
function test(name,fn){tests.push({name,fn});}
test('saving then locking preserves ciphertext salt and correct master password',async()=>{
  const a=createApp();const k=await initialize(a,1,[entry('A','saved','v1')]);
  a.node('edit-title').value='added';a.node('edit-password').value='v2';
  a.api.saveEdit();a.api.lockApp(true);await delay();await a.api.flush();
  const blob=a.api.getBlob();assert.equal(blob.salt,a.api.b64(new Uint8Array(16).fill(1)));
  const data=await a.api.decryptWith(k,blob.iv,blob.ct,a.api.aadOfBlob(blob));
  assert(data.entries.length>=1);assert.equal(a.api.getState().vault.entries.length,0);
});
test('failed new-entry write leaves memory and disk unchanged and retries once',async()=>{
  const a=createApp();await initialize(a,2,[]);const old=a.storage.get(STORE);
  a.node('edit-title').value='added';a.fail(STORE);a.api.saveEdit();await delay();
  assert.equal(a.api.getState().vault.entries.length,0);assert.equal(a.storage.get(STORE),old);
  a.fail(null);a.api.saveEdit();await delay();assert.equal(a.api.getState().vault.entries.length,1);
});
test('failed snapshot write reports failure and preserves prior snapshots',async()=>{
  const a=createApp();await initialize(a,3,[entry('A','snap','v1')]);a.fail(SNAP);
  const result=await a.api.makeSnapshot('archive',true).catch(()=>false);
  assert.equal(result,false);assert.equal(a.api.readSnaps().length,0);
  assert(!a.notices.some(n=>n.msg==='已存为永久存档'));
});
test('restore aborts when safety snapshot cannot be written',async()=>{
  const a=createApp();await initialize(a,4,[entry('A','snap','v1')]);await a.api.makeSnapshot('manual');
  const s=a.api.readSnaps()[0];a.api.getState().vault.entries[0].password='v2';await a.api.persist();
  a.fail(SNAP);await a.api.snapRestore(s.id);await delay();
  assert.equal(a.api.getState().vault.entries[0].password,'v2');
});
test('key rotation migrates all archives and a failed group write retains old key',async()=>{
  const a=createApp();await initialize(a,5,[entry('A','snap','v1')]);await a.api.makeSnapshot('archive',true);
  a.api.enableMasterPassword('New master passphrase 293!');await a.idle();
  assert.equal((await a.api.decryptSnap(a.api.readSnaps()[0])).entries[0].password,'v1');
  const before=a.storage.get(STORE),salt=a.api.getState().salt;
  a.fail(SNAP);a.api.enableMasterPassword('Another master passphrase 857!');await a.idle();
  assert.equal(a.storage.get(STORE),before);assert.equal(a.api.getState().salt,salt);
  assert.equal((await a.api.decryptSnap(a.api.readSnaps()[0])).entries[0].password,'v1');
});
test('temporary device-key read failure preserves encrypted vault',async()=>{
  const a=createApp();a.storage.set(STORE,JSON.stringify({mode:'device',ct:'saved',iv:'saved'}));
  a.api.prepareDeviceReadFailure();a.api.init();await a.idle();assert(a.storage.has(STORE));
});
test('v4 backup uses its own salt and backup password in another vault',async()=>{
  const a=createApp();await initialize(a,6,[entry('A','source','v1')]);const payload=a.api.backupPayload();
  const b=createApp();await initialize(b,7,[]);
  const data=await b.api.decryptBackup(payload.blob,'sample-master-password');
  assert.equal(data.entries[0].password,'v1');
  await assert.rejects(b.api.decryptBackup(payload.blob,'wrong master password'));
});
test('lost old archive blocks rotation without changing any encrypted files',async()=>{
  const a=createApp();await initialize(a,8,[entry('A','snap','v1')]);await a.api.makeSnapshot('archive',true);
  const snaps=a.api.readSnaps();snaps[0].ct='AAAA';a.storage.set(SNAP,JSON.stringify(snaps));
  const before=a.storage.get(STORE),salt=a.api.getState().salt,snapRaw=a.storage.get(SNAP);
  a.api.enableMasterPassword('New master passphrase 293!');await a.idle();
  assert.equal(a.storage.get(STORE),before);assert.equal(a.storage.get(SNAP),snapRaw);assert.equal(a.api.getState().salt,salt);
});
test('removed last category clears stale filter',async()=>{
  const a=createApp();await initialize(a,9,[entry('A','plain','v1')]);a.api.state({catFilter:'社交'});
  a.api.renderFilterbar();assert.equal(a.api.visibleEntries().length,1);
});
test('trash restore preserves overwritten current version',async()=>{
  const a=createApp();await initialize(a,10,[entry('A','trash','v2')]);
  a.api.getState().vault.trash=[{id:'T',srcId:'A',at:Date.now(),reason:'edited',snapshot:{title:'trash',password:'v1'}}];
  await a.api.trashRestore('T');await delay();
  assert.equal(a.api.getState().vault.entries[0].password,'v1');
  assert(a.api.getState().vault.trash.some(t=>t.snapshot.password==='v2'));
});
test('manual backups do not evict daily backups inside retention window',async()=>{
  const a=createApp();a.api.state({settings:{snapDays:7}});
  const snaps=Array.from({length:8},(_,i)=>({id:String(i),ts:Date.now()-i*60000,kind:i===7?'auto':'manual'}));
  assert(a.api.snapTrim(snaps).some(s=>s.kind==='auto'));
});
test('new weak master passwords rejected but repetition is weak in health',async()=>{
  const a=createApp();assert(a.api.newPasswordError('123456'));assert(a.api.newPasswordError('aaaaaaaaaaaaaaaaaaaaaaaa'));
  assert.equal(a.api.newPasswordError('山海之间 bright moon 294!'),'');assert(a.api.strengthOf('a'.repeat(24)).pct<35);
});
test('generator contains every selected group and rejects empty selection',async()=>{
  const a=createApp();for(let i=0;i<100;i++){
    const s=a.api.generatePassword({length:6,upper:true,lower:true,digits:true,symbols:true});
    assert(/[A-Z]/.test(s));assert(/[a-z]/.test(s));assert(/[0-9]/.test(s));assert(/[^A-Za-z0-9]/.test(s));
  }
  assert.throws(()=>a.api.generatePassword({length:6}));
});
test('write queue merges independent pending mutations without lost updates',async()=>{
  const a=createApp();await initialize(a,11,[]);
  await Promise.all([a.api.commitVault(v=>v.entries.push(entry('A','first','v1'))),a.api.commitVault(v=>v.entries.push(entry('B','second','v2')))]);
  assert.equal(a.api.getState().vault.entries.length,2);
});
test('crash recovery restores the whole pre-migration group',async()=>{
  const a=createApp();await initialize(a,12,[entry('A','original','v1')]);await a.api.makeSnapshot('archive',true);
  const before={};for(const k of [STORE,SNAP,'pwvault.guard.v1'])before[k]=a.storage.get(k)??null;
  a.storage.set('pwvault.transaction.v1',JSON.stringify({v:1,before}));
  a.storage.set(STORE,'partially-migrated');a.storage.set(SNAP,'[]');
  a.api.recoverTransaction();for(const k of Object.keys(before))assert.equal(a.storage.get(k),before[k]);
  assert(!a.storage.has('pwvault.transaction.v1'));
});
test('main-write failure rolls back already migrated snapshots',async()=>{
  const a=createApp();await initialize(a,13,[entry('A','original','v1')]);await a.api.makeSnapshot('archive',true);
  const originalBlob=a.storage.get(STORE),originalSnaps=a.storage.get(SNAP),originalSalt=a.api.getState().salt;
  a.fail(STORE);await a.api.enableMasterPassword('New master passphrase 293!');
  assert.equal(a.storage.get(STORE),originalBlob);assert.equal(a.storage.get(SNAP),originalSnaps);assert.equal(a.api.getState().salt,originalSalt);
  assert(!a.storage.has('pwvault.transaction.v1'));
});
test('legacy six-character master password still unlocks without new-password rule',async()=>{
  const a=createApp();await initialize(a,14,[entry('A','legacy','v1')],'123456');a.api.lockApp(true);a.api.spyEnter();
  a.api.doUnlock('123456');await a.idle();assert.equal(a.window.__entered,1);assert.equal(a.api.getState().vault.entries[0].id,'A');
});
test('lock while legacy upgrade is deriving a key prevents late reopen',async()=>{
  const a=createApp();const oldKey=await initialize(a,15,[entry('A','legacy','v1')],'123456');a.api.spyEnter();
  const finishing=a.api.finishUnlock(oldKey,{mode:'password',iter:600000,salt:a.api.b64(new Uint8Array(16).fill(15)),data:{v:3,entries:[entry('A','legacy','v1')],trash:[]},password:'123456',hadAad:false,seq:1});
  a.api.lockApp(true);await finishing;assert.equal(a.window.__entered||0,0);assert.equal(a.api.getState().vault.entries.length,0);
});
test('native file success is reported only after actual host callback',async()=>{
  let request;const a=createApp({window:{DesktopBridge:{saveFile(...args){request=args;}}}});
  const pending=a.api.downloadBlob('captured bytes','test.json','application/json');
  assert.equal(request.length,4);assert.equal(a.notices.length,0);
  a.window.__vaultFileResult(request[3],'cancel','');assert.equal(await pending,false);assert.equal(a.notices.length,0);
  const next=a.api.downloadBlob('captured bytes','test.json','application/json');
  a.window.__vaultFileResult(request[3],'success','真实保存完成');assert.equal(await next,true);assert.equal(a.notices.at(-1).msg,'真实保存完成');
});
test('browser clipboard cleanup preserves newer external content',async()=>{
  let text='';const a=createApp({navigator:{clipboard:{writeText:async value=>{text=value;},readText:async()=>text}},window:{isSecureContext:true}});
  await initialize(a,16,[]);a.api.copyText('sample-secret','copied',true);await delay();text='external text';
  await a.api.clearOwnedClipboard(1,'sample-secret');assert.equal(text,'external text');
});
test('old asynchronous clipboard check cannot cancel newer app ownership',async()=>{
  let text='',release,reading=false;
  const a=createApp({navigator:{clipboard:{writeText:async value=>{text=value;},readText:async()=>reading?new Promise(r=>{release=r;}):text}},window:{isSecureContext:true}});
  await initialize(a,17,[]);a.api.copyText('old-secret','copied',true);await delay();reading=true;
  const oldClear=a.api.clearOwnedClipboard(1,'old-secret');
  a.api.copyText('new-secret','copied',true);await delay();reading=false;release('old-secret');await oldClear;
  await a.api.clearOwnedClipboard(2,'new-secret');assert.equal(text,'');
});
test('locking after encryption starts preserves captured salt and keeps UI locked',async()=>{
  const gate=cryptoGate('encrypt'),a=createApp({crypto:gate.crypto});const key=await initialize(a,18,[entry('A','old','v1')]);
  a.node('edit-title').value='new';a.node('edit-password').value='v2';gate.arm();
  const saving=a.api.saveEdit();await gate.started;a.api.lockApp(true);gate.release();await saving;
  const blob=a.api.getBlob();assert.equal(blob.salt,a.api.b64(new Uint8Array(16).fill(18)));
  assert.equal((await a.api.decryptWith(key,blob.iv,blob.ct,a.api.aadOfBlob(blob))).entries.length,2);
  assert.equal(a.api.getState().vault.entries.length,0);
});
test('locking during migration digest cannot commit or resurrect a session',async()=>{
  const gate=cryptoGate('digest'),a=createApp({crypto:gate.crypto});await initialize(a,19,[entry('A','old','v1')]);await a.api.makeSnapshot('archive',true);
  const originalBlob=a.storage.get(STORE),originalSnaps=a.storage.get(SNAP);gate.arm();
  const rotation=a.api.enableMasterPassword('New master passphrase 293!');await gate.started;a.api.lockApp(true);gate.release();await rotation;
  assert.equal(a.storage.get(STORE),originalBlob);assert.equal(a.storage.get(SNAP),originalSnaps);assert.equal(a.api.getState().vault.entries.length,0);
});
test('first restore commits a legacy backup and keeps its original short password',async()=>{
  const source=createApp();await initialize(source,20,[entry('A','legacy','v1')],'123456');
  const target=createApp();const decoded=await target.api.decryptBackup(source.api.backupPayload().blob,'123456',true);target.api.spyEnter();
  target.api.pendingImport({data:decoded.data,context:decoded,fresh:true,session:target.api.getState().session});
  await target.api.confirmImport(false);assert.equal(target.api.getState().vault.entries[0].id,'A');
  const blob=target.api.getBlob();assert.equal(blob.salt,source.api.getBlob().salt);
  target.api.lockApp(true);await target.api.doUnlock('123456');assert.equal(target.api.getState().vault.entries[0].id,'A');
});
test('import merge preserves unrelated entries and overwritten versions; replace keeps a safety snapshot',async()=>{
  const a=createApp();await initialize(a,21,[entry('A','current','v2'),entry('B','unrelated','vB')]);
  const incoming={v:3,entries:[entry('A','older','v1'),entry('C','incoming','vC')],trash:[]};
  a.api.pendingImport({data:incoming,fresh:false,session:a.api.getState().session});await a.api.confirmImport(false);
  assert.equal(a.api.getState().vault.entries.length,3);assert(a.api.getState().vault.trash.some(t=>t.snapshot.password==='v2'));
  a.api.pendingImport({data:incoming,fresh:false,session:a.api.getState().session});await a.api.confirmImport(true);
  assert.equal(a.api.getState().vault.entries.length,2);assert(!a.api.getState().vault.entries.some(e=>e.id==='B'));
  assert(a.api.readSnaps().some(s=>s.kind==='before-restore'&&s.count===3));
});
test('import refuses merge and replace if the safety snapshot write fails',async()=>{
  const a=createApp();await initialize(a,22,[entry('A','current','v2')]);const before=a.storage.get(STORE);
  a.fail(SNAP);a.api.pendingImport({data:{v:3,entries:[entry('B','incoming','vB')],trash:[]},fresh:false,session:a.api.getState().session});
  await a.api.confirmImport(false);assert.equal(a.storage.get(STORE),before);assert.equal(a.api.getState().vault.entries[0].id,'A');
  await a.api.confirmImport(true);assert.equal(a.storage.get(STORE),before);
});
test('native sensitive copy waits for callback and receives TTL and request ID',async()=>{
  let request;const a=createApp({window:{DesktopBridge:{copySensitive(...args){request=args;}}}});await initialize(a,23,[]);
  a.api.copyText('synthetic secret','copied',true);assert.equal(request.length,3);assert.equal(request[1],60);assert.equal(a.notices.length,0);
  a.window.__vaultClipboardResult(request[2],true,'');assert.equal(a.notices.at(-1).msg,'copied');
});
test('incomplete crash journal is rejected before changing any encrypted file',async()=>{
  const a=createApp();await initialize(a,24,[entry('A','old','v1')]);await a.api.makeSnapshot('archive',true);
  const before=a.storage.get(SNAP);a.storage.set('pwvault.transaction.v1',JSON.stringify({v:1,before:{[SNAP]:'[]'}}));
  assert.throws(()=>a.api.recoverTransaction());assert.equal(a.storage.get(SNAP),before);
});
test('late biometric result is canceled by locking',async()=>{
  const a=createApp({window:{AndroidBridge:{bioAvailable:()=>true,bioHas:()=>true,bioUnlock(){}}}});await initialize(a,25,[]);
  const request=a.api.bioUnlock();a.api.lockApp(true);a.window.__vaultBioResult(true,'synthetic master password');
  assert.equal(await request,null);
});
test('locking during biometric password verification prevents sending old credentials to the host',async()=>{
  let sent=0;const gate=cryptoGate('deriveKey');
  const a=createApp({crypto:gate.crypto,window:{AndroidBridge:{bioEnable(){sent++;}}}});await initialize(a,26,[]);
  a.node('bio-pw').value='sample-master-password';gate.arm();const enabling=a.api.onBioSave();
  await gate.started;a.api.lockApp(true);gate.release();await enabling;await delay();assert.equal(sent,0);
});
test('same-sequence ciphertext replacement during encryption cannot be overwritten',async()=>{
  const gate=cryptoGate('encrypt'),a=createApp({crypto:gate.crypto});await initialize(a,27,[entry('A','old','v1')]);
  gate.arm();const saving=a.api.commitVault(v=>v.entries.push(entry('B','new','v2')));await gate.started;
  const replacement=JSON.stringify({...a.api.getBlob(),ct:'other-window-ciphertext'});a.storage.set(STORE,replacement);gate.release();
  await assert.rejects(saving);assert.equal(a.storage.get(STORE),replacement);assert.equal(a.api.getState().vault.entries.length,1);
});
test('other-window deletion during encryption cannot resurrect a removed vault',async()=>{
  const gate=cryptoGate('encrypt'),a=createApp({crypto:gate.crypto});await initialize(a,28,[entry('A','old','v1')]);
  gate.arm();const saving=a.api.commitVault(v=>v.entries.push(entry('B','new','v2')));await gate.started;
  a.storage.delete(STORE);gate.release();await assert.rejects(saving);assert(!a.storage.has(STORE));
});
test('snapshot encryption cannot append an old-key snapshot after another window rotates',async()=>{
  const gate=cryptoGate('encrypt'),a=createApp({crypto:gate.crypto});await initialize(a,29,[entry('A','old','v1')]);
  gate.arm();const saving=a.api.makeSnapshot('archive',true);await gate.started;
  a.storage.set(STORE,JSON.stringify({...a.api.getBlob(),seq:a.api.getBlob().seq+1,salt:'new-window-salt'}));gate.release();
  await assert.rejects(saving);assert.equal(a.api.readSnaps().length,0);
});
test('rotation rechecks snapshot identity after waiting for its digest',async()=>{
  const gate=cryptoGate('digest'),a=createApp({crypto:gate.crypto});await initialize(a,30,[entry('A','old','v1')]);await a.api.makeSnapshot('archive',true);
  const original=a.storage.get(STORE);gate.arm();const rotation=a.api.enableMasterPassword('New master passphrase 293!');await gate.started;
  const replacement='[]';a.storage.set(SNAP,replacement);gate.release();assert.equal(await rotation,false);
  assert.equal(a.storage.get(STORE),original);assert.equal(a.storage.get(SNAP),replacement);
});
test('a simultaneous second window cannot overwrite the first window when origin locks are available',async()=>{
  let lockTail=Promise.resolve(),requests=0;const locks={request(name,options,task){requests++;const result=lockTail.then(task);lockTail=result.catch(()=>{});return result;}};
  const storage=new Map(),a=createApp({storage,navigator:{locks}});await initialize(a,31,[entry('A','original','v1')]);
  const b=createApp({storage,navigator:{locks}});b.api.spyEnter();await b.api.doUnlock('sample-master-password');
  const results=await Promise.allSettled([a.api.commitVault(v=>v.entries.push(entry('B','first','v2'))),b.api.commitVault(v=>v.entries.push(entry('C','second','v3')))]);
  assert.equal(results.filter(r=>r.status==='fulfilled').length,1);assert(requests>=3);
  const reader=createApp({storage});reader.api.spyEnter();await reader.api.doUnlock('sample-master-password');
  assert.equal(reader.api.getState().vault.entries.length,2);
});
test('first restore cannot reopen the interface after locking during guard hashing',async()=>{
  const source=createApp();await initialize(source,32,[entry('A','backup','v1')]);
  const gate=cryptoGate('digest'),target=createApp({crypto:gate.crypto});target.api.spyEnter();
  const decoded=await target.api.decryptBackup(source.api.backupPayload().blob,'sample-master-password',true);
  target.api.pendingImport({data:decoded.data,context:decoded,fresh:true,session:target.api.getState().session});
  gate.arm();const restoring=target.api.confirmImport(false);await gate.started;target.api.lockApp(true);gate.release();await restoring;
  assert.equal(target.window.__entered||0,0);assert.equal(target.api.getState().vault.entries.length,0);
});
(async()=>{let failed=0;for(const t of tests){try{await t.fn();console.log('PASS '+t.name);}catch(e){failed++;console.log('FAIL '+t.name+'\n  '+e.message);}}console.log(`${tests.length-failed}/${tests.length} passed`);if(failed)process.exitCode=1;})();
