async(page)=>{
  const browser=page.context().browser(),contexts=[],results=[];
  const check=(name,value,detail)=>{results.push({name,passed:!!value,detail});if(!value)throw new Error(name);};
  const pwd='Offline local master 638!';
  async function createAt(url,options){const c=await browser.newContext(options||{});contexts.push(c);await c.addInitScript(()=>localStorage.setItem('pwvault.settings.v3',JSON.stringify({welcomed:true,guideSeen:true,autolock:0,snapAuto:0})));const p=await c.newPage();p.setDefaultTimeout(6000);await p.goto(url);return {c,p};}
  async function save(p){await p.locator('#pw1').fill(pwd);await p.locator('#pw2').fill(pwd);await p.locator('#lock-submit').click();await p.locator('#screen-main').waitFor({state:'visible'});await p.locator('#btn-add').click();await p.locator('#edit-title').fill('离线测试账号');await p.locator('#edit-password').fill('offline secret 918!');await p.locator('#edit-save').click();await p.locator('#sheet-edit').waitFor({state:'hidden'});}
  async function reload(p){await p.reload();await p.locator('#pw1').fill(pwd);await p.locator('#lock-submit').click();await p.locator('#screen-main').waitFor({state:'visible'});}
  try{
    const {c,p}=await createAt('http://127.0.0.1:9783/');await save(p);
    await p.waitForFunction(()=>!!navigator.serviceWorker.controller);
    check('PWA完整缓存含新增界面文件',await p.evaluate(async()=>{const cache=await caches.open('pwvault-cache-v4.3.0-1');return !!await cache.match('./ui.js')&&!!await cache.match('./app.js')&&!!await cache.match('./index.html');}));
    await c.setOffline(true);await reload(p);check('断网重载后可解锁已保存记录',await p.locator('#list').textContent().then(t=>t.includes('离线测试账号')));await c.setOffline(false);
    const local=await createAt('http://127.0.0.1:8765/index.html',{serviceWorkers:'block'});await save(local.p);await reload(local.p);
    check('本地HTML直接打开保存重启可用',await local.p.locator('#list').textContent().then(t=>t.includes('离线测试账号')));
    await local.p.locator('#btn-add').click();await local.p.locator('#edit-title').fill('focus fixture');await local.p.keyboard.press('Shift+Tab');
    check('弹层焦点限制在当前对话框',await local.p.evaluate(()=>document.getElementById('sheet-edit').contains(document.activeElement)&&document.getElementById('app').inert));
    return {passed:results.filter(r=>r.passed).length,total:results.length,results};
  }catch(e){return {passed:results.filter(r=>r.passed).length,total:results.length,results,error:String(e.stack||e)};}
  finally{for(const c of contexts)await c.close();}
}
