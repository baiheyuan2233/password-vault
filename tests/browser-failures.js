async(page)=>{
  const browser=page.context().browser(),contexts=[],results=[];
  const check=(name,value)=>{results.push({name,passed:!!value});if(!value)throw new Error(name);};
  const pwd='Fault test master 274!',base=globalThis.VAULT_TEST_BASE||'http://127.0.0.1:8765/index.html';
  async function fresh(before){const c=await browser.newContext({serviceWorkers:'block'});contexts.push(c);await c.addInitScript(()=>localStorage.setItem('pwvault.settings.v3',JSON.stringify({welcomed:true,guideSeen:true,autolock:0,snapAuto:0})));if(before)await c.addInitScript(before);const p=await c.newPage();p.setDefaultTimeout(6000);await p.goto(base);return p;}
  async function create(p){await p.locator('#pw1').fill(pwd);await p.locator('#pw2').fill(pwd);await p.locator('#lock-submit').click();await p.locator('#screen-main').waitFor({state:'visible'});}
  async function add(p,title){await p.locator('#btn-add').click();await p.locator('#edit-title').fill(title);await p.locator('#edit-password').fill('fault secret 523!');await p.locator('#edit-save').click();}
  async function settings(p){await p.locator('#btn-more').click();await p.locator('[data-menu="settings"]').click();}
  async function importFile(p,body,password){await p.locator('#import-file').setInputFiles({name:'fixture.json',mimeType:'application/json',buffer:Buffer.from(body)});await p.locator('#sheet-masterpw').waitFor({state:'visible'});await p.locator('#mp-pw1').fill(password);await p.locator('#mp-save').click();}
  try{
    const a=await fresh();await create(a);await add(a,'被备份的原记录');await a.locator('#sheet-edit').waitFor({state:'hidden'});
    const backup=await a.evaluate(()=>JSON.stringify({blob:JSON.parse(localStorage.getItem('pwvault.blob.v1'))}));
    await a.evaluate(()=>{const original=crypto.subtle.encrypt.bind(crypto.subtle);crypto.subtle.encrypt=function(){const args=arguments;window.__gateEntered=true;return new Promise(resolve=>window.__releaseEncryption=resolve).then(()=>original(...args));};});
    await add(a,'加密期间锁定的记录');await a.waitForFunction(()=>window.__gateEntered);await a.evaluate(()=>{window.__vaultNativeLock();window.__releaseEncryption();});await a.locator('#screen-lock').waitFor({state:'visible'});await a.waitForTimeout(250);
    check('真实加密过程中锁定不会被旧保存回调重开',await a.locator('#screen-lock').isVisible());await a.reload();await a.locator('#pw1').fill(pwd);await a.locator('#lock-submit').click();await a.locator('#screen-main').waitFor({state:'visible'});
    check('真实加密过程中锁定后原密码仍能打开已提交数据',(await a.locator('#list').textContent()).includes('加密期间锁定的记录'));
    await settings(a);const raw=await a.evaluate(()=>localStorage.getItem('pwvault.blob.v1'));await importFile(a,backup,'wrong backup password');await a.waitForFunction(()=>document.getElementById('toast').textContent.includes('导入未完成'));check('错误备份密码不会修改当前库',await a.evaluate(raw=>localStorage.getItem('pwvault.blob.v1')===raw,raw));
    await importFile(a,backup,pwd);await a.locator('#sheet-import').waitFor({state:'visible'});
    await a.evaluate(()=>{const set=Storage.prototype.setItem;Storage.prototype.setItem=function(k,v){if(k==='pwvault.snapshots.v1')throw new DOMException('fixture quota','QuotaExceededError');return set.call(this,k,v);};window.__restoreSet=()=>Storage.prototype.setItem=set;});
    await a.locator('#import-replace').click();await a.locator('#sheet-confirm').waitFor({state:'visible'});await a.locator('#confirm-ok').click();await a.waitForFunction(()=>document.getElementById('toast').textContent.includes('导入未提交'));check('替换前保护快照失败停止写入并保留库',await a.evaluate(raw=>localStorage.getItem('pwvault.blob.v1')===raw,raw));
    await a.evaluate(()=>window.__restoreSet());await a.locator('#import-replace').click();await a.locator('#confirm-ok').click();await a.locator('#sheet-import').waitFor({state:'hidden'});
    check('替换完成且旧全部内容保存为保护快照',(await a.locator('#list').textContent()).includes('被备份的原记录')&&!(await a.locator('#list').textContent()).includes('加密期间锁定的记录')&&await a.evaluate(()=>JSON.parse(localStorage.getItem('pwvault.snapshots.v1')).some(s=>s.kind==='before-restore')));
    const r=await fresh(()=>localStorage.setItem('pwvault.blob.v1','{broken-fixture'));
    await r.locator('#sheet-recovery').waitFor({state:'visible'});check('损坏启动保留原密文并显示恢复页',await r.evaluate(()=>localStorage.getItem('pwvault.blob.v1')==='{broken-fixture'));
    const dlPromise=r.waitForEvent('download',{timeout:6000});await r.locator('#recovery-export').click();const dl=await dlPromise;const stream=await dl.createReadStream();let text='';for await(const chunk of stream)text+=chunk.toString('utf8');check('故障导出包含原始文件',text.includes('{broken-fixture'));
    await r.locator('#recovery-reset').click();await r.locator('#confirm-ok').click();await r.locator('#confirm-cancel').click();check('重置第二次确认取消后原文件保留',await r.evaluate(()=>localStorage.getItem('pwvault.blob.v1')==='{broken-fixture'));
    return {passed:results.filter(r=>r.passed).length,total:results.length,results};
  }catch(e){return {passed:results.filter(r=>r.passed).length,total:results.length,results,error:String(e.stack||e)};}
  finally{for(const c of contexts)await c.close();}
}
