async (page) => {
  const browser = page.context().browser();
  const contexts = [];
  const results = [];
  const base = globalThis.VAULT_TEST_BASE || 'http://127.0.0.1:8765/index.html';
  const password = 'Mountain river master 827!';
  const nextPassword = 'Bright morning changed 923!';
  const secret = 'Browser account secret 739!';
  const check = (name, value, detail) => {results.push({name,passed:!!value,detail});if(!value)throw new Error(name);};
  async function fresh() {
    const context = await browser.newContext({serviceWorkers:'block',acceptDownloads:true,viewport:{width:390,height:844}});
    contexts.push(context);
    await context.addInitScript(()=>{if(!localStorage.getItem('pwvault.settings.v3'))localStorage.setItem('pwvault.settings.v3',JSON.stringify({welcomed:true,guideSeen:true,autolock:0,snapAuto:0}));});
    const p = await context.newPage();p.setDefaultTimeout(7000);await p.goto(base);return p;
  }
  async function create(p,pw) {await p.locator('#pw1').fill(pw);await p.locator('#pw2').fill(pw);await p.locator('#lock-submit').click();await p.locator('#screen-main').waitFor({state:'visible'});}
  async function settings(p) {await p.locator('#btn-more').click();await p.locator('[data-menu="settings"]').click();}
  async function unlock(p,pw) {await p.locator('#pw1').fill(pw);await p.locator('#lock-submit').click();await p.locator('#screen-main').waitFor({state:'visible'});}
  try {
    const a = await fresh();
    await a.locator('#pw1').fill('123456');await a.locator('#pw2').fill('123456');await a.locator('#lock-submit').click();
    check('新建时拒绝过短主密码',await a.locator('#screen-lock').isVisible()&&await a.locator('#lock-error').isVisible());
    await create(a,password);await a.locator('#btn-add').click();await a.locator('#edit-title').fill('学校测试账号');await a.locator('#edit-password').fill(secret);await a.locator('#edit-save').click();await a.locator('#sheet-edit').waitFor({state:'hidden'});
    check('新增保存后列表可见',await a.locator('#list').textContent().then(t=>t.includes('学校测试账号')));
    await a.setViewportSize({width:320,height:800});await a.evaluate(()=>document.documentElement.style.fontSize='122%');
    check('320宽度大字体无横向溢出',await a.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    check('列表主要按钮至少48像素',await a.locator('.entry-actions button').evaluateAll(bs=>bs.every(b=>b.getBoundingClientRect().width>=48&&b.getBoundingClientRect().height>=48)));
    await a.screenshot({path:'./screenshots/05-小屏大字体.png',fullPage:true});
    await settings(a);
    const downloadPromise=a.waitForEvent('download',{timeout:7000});await a.locator('#set-export').click();const dl=await downloadPromise;
    check('浏览器真实发起JSON文件下载',dl.suggestedFilename().endsWith('.json'));
    const stream=await dl.createReadStream();let contents='';for await(const chunk of stream)contents+=chunk.toString('utf8');
    const payload=JSON.parse(contents);check('加密备份包含参数且不含明文密码',payload.blob.salt&&payload.blob.iv&&payload.blob.ct&&!contents.includes(secret));
    await a.locator('#set-archive-entry').click();await a.locator('#arch-current').click();await a.waitForFunction(()=>JSON.parse(localStorage.getItem('pwvault.snapshots.v1')||'[]').some(s=>s.archived));
    check('永久存档真实写入',await a.evaluate(()=>JSON.parse(localStorage.getItem('pwvault.snapshots.v1')).some(s=>s.archived)));
    await a.locator('#sheet-archive [data-back]').click();
    await a.locator('#set-changepw').click();await a.locator('#mp-pw1').fill(nextPassword);await a.locator('#mp-pw2').fill(nextPassword);await a.locator('#mp-save').click();await a.locator('#sheet-masterpw').waitFor({state:'hidden'});
    await a.locator('#mask').waitFor({state:'hidden'});
    check('主密码轮换后快照带新参数',await a.evaluate(()=>{const b=JSON.parse(localStorage.getItem('pwvault.blob.v1'));return JSON.parse(localStorage.getItem('pwvault.snapshots.v1')).every(s=>s.salt===b.salt);}));
    await a.reload();await unlock(a,nextPassword);await settings(a);await a.locator('#set-archive-entry').click();await a.locator('[data-snap-act="preview"]').first().click();await a.locator('#sheet-preview').waitFor({state:'visible'});
    check('修改主密码并重启后旧存档可预览',await a.locator('#preview-body').textContent().then(t=>t.includes('学校测试账号')));
    await a.evaluate(()=>window.__vaultNativeLock());await a.locator('#screen-lock').waitFor({state:'visible'});
    check('锁定清理全部敏感DOM',await a.evaluate(s=>![...document.querySelectorAll('input,textarea')].some(e=>e.value.includes(s))&&!document.body.textContent.includes(s),secret));

    const b = await fresh();await create(b,'Other current master 194!');
    await b.locator('#btn-add').click();await b.locator('#edit-title').fill('当前保留账号');await b.locator('#edit-password').fill('existing secret 472!');await b.locator('#edit-save').click();await b.locator('#sheet-edit').waitFor({state:'hidden'});await settings(b);
    await b.locator('#import-file').setInputFiles({name:'old-v4-backup.json',mimeType:'application/json',buffer:Buffer.from(contents)});
    await b.locator('#sheet-masterpw').waitFor({state:'visible'});await b.locator('#mp-pw1').fill(password);await b.locator('#mp-save').click();await b.locator('#sheet-import').waitFor({state:'visible'});
    check('跨密码箱独立备份密码成功解密',await b.locator('#import-preview').textContent().then(t=>t.includes('学校测试账号')));
    check('导入预览不显示密码',!(await b.locator('#sheet-import').textContent()).includes(secret));
    await b.screenshot({path:'./screenshots/06-备份恢复预览.png',animations:'disabled'});
    await b.locator('#import-merge').click();await b.locator('#sheet-import').waitFor({state:'hidden'});
    check('合并保留当前和备份两条记录',await b.locator('#list').textContent().then(t=>t.includes('当前保留账号')&&t.includes('学校测试账号')));
    await b.reload();await unlock(b,'Other current master 194!');check('合并后保持当前主密码',await b.locator('#list').textContent().then(t=>t.includes('学校测试账号')));

    const c = await fresh();check('首次设置提供恢复入口',await c.locator('#lock-restore').isVisible());
    await c.locator('#import-file').setInputFiles({name:'first-restore.json',mimeType:'application/json',buffer:Buffer.from(contents)});await c.locator('#sheet-masterpw').waitFor({state:'visible'});await c.locator('#mp-pw1').fill(password);await c.locator('#mp-save').click();await c.locator('#sheet-import').waitFor({state:'visible'});await c.locator('#import-replace').click();await c.locator('#screen-main').waitFor({state:'visible'});
    check('首次恢复成功进入备份内容',await c.locator('#list').textContent().then(t=>t.includes('学校测试账号')));
    await c.reload();await unlock(c,password);check('首次恢复重启后用备份原密码解锁',await c.locator('#list').textContent().then(t=>t.includes('学校测试账号')));
    return {passed:results.filter(r=>r.passed).length,total:results.length,results};
  } catch(error) {return {passed:results.filter(r=>r.passed).length,total:results.length,results,error:String(error.stack||error)};}
  finally {for(const context of contexts)await context.close();}
}
