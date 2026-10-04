async (page) => {
  const contexts=[],results=[];
  const base='http://127.0.0.1:8765/index.html';
  const screenshots='./screenshots/';
  const check=(name,passed,detail)=>{results.push({name,passed:!!passed,detail});if(!passed)throw Error(name+' '+JSON.stringify(detail));};
  async function fresh(width,scale,skip=true) {
    const c=await page.context().browser().newContext({serviceWorkers:'block',viewport:{width,height:900}});contexts.push(c);
    if(skip)await c.addInitScript(({scale})=>localStorage.setItem('pwvault.settings.v3',JSON.stringify({welcomed:true,guideSeen:true,autolock:0,lockOnHide:0,snapshot:0,fontScale:scale})),{scale});
    const p=await c.newPage();await p.goto(base);return p;
  }
  async function create(p) {await p.locator('#pw1').fill('Quiet mountain river 937!');await p.locator('#pw2').fill('Quiet mountain river 937!');await p.locator('#lock-submit').click();await p.locator('#screen-main').waitFor({state:'visible'});}
  async function noOverflow(p,id) {return p.locator('#'+id+' .sheet-body').evaluate(e=>e.scrollWidth<=e.clientWidth+1);}
  async function menu(p,act) {await p.locator('#btn-more').click();await p.locator('[data-menu="'+act+'"]').click();}
  try {
    const first=await fresh(390,1,false);
    check('欢迎介绍收敛为三项用途',await first.locator('.welcome-item').count()===3);
    await first.locator('#welcome-ok').click();await create(first);await first.locator('#sheet-guide').waitFor({state:'visible'});
    check('快速上手只有三步',await first.locator('.guide-step').count()===3);
    check('完成后默认不再自动显示引导',await first.locator('#guide-dismiss').isChecked());
    await first.locator('#guide-ok').click();await first.reload();
    await first.locator('#pw1').fill('Quiet mountain river 937!');await first.locator('#lock-submit').click();await first.locator('#screen-main').waitFor({state:'visible'});
    check('重新解锁不重复出现引导',!await first.locator('#sheet-guide').isVisible());
    for(const width of [320,390]) {
      const p=await fresh(width,1.22);await create(p);await p.locator('#btn-add').click();await p.locator('#edit-title').fill('界面规则测试');
      await p.locator('#edit-password').fill('original value before generating');
      await p.locator('#edit-rules-toggle').click();
      await p.locator('#edit-gen-length').evaluate(e=>{e.value='64';e.dispatchEvent(new Event('input',{bubbles:true}));});
      await p.locator('#edit-gen-symbols-text').fill('!@');await p.locator('#edit-gen-exclude').fill('aAbB2!');await p.locator('#edit-gen-nosimilar').check();
      check(width+' 调整规则不会覆盖原密码',await p.locator('#edit-password').inputValue()==='original value before generating');
      await p.locator('#edit-gen-exclude').press('Enter');check(width+' 规则输入回车不会误保存',await p.locator('#sheet-edit').isVisible());
      await p.locator('#edit-gen-apply').click();
      const pw=await p.locator('#edit-password-visible').inputValue();
      check(width+' 自定义64位密码符合全部限制',pw.length===64&&!/[0Oo1lIaAbB2!]/.test(pw)&&/^[A-Za-z0-9@]+$/.test(pw)&&/[A-Z]/.test(pw)&&/[a-z]/.test(pw)&&/[0-9]/.test(pw)&&/@/.test(pw));
      const size=await p.locator('#edit-password-visible').evaluate(e=>({cw:e.clientWidth,sw:e.scrollWidth,ch:e.clientHeight,sh:e.scrollHeight}));
      check(width+' 密码完整换行且无内部滚动',size.sw<=size.cw+1&&size.sh<=size.ch+1,size);
      check(width+' 新增页面无横向溢出',await noOverflow(p,'sheet-edit'));
      await p.locator('#edit-gen-symbols-text').fill('');await p.locator('#edit-gen-apply').click();
      check(width+' 不可满足的规则保留原密码并提示',await p.locator('#edit-password').inputValue()===pw&&!!await p.locator('#edit-gen-error').textContent());
      await p.locator('#edit-gen-symbols-text').fill('!@');
      await p.locator('.eye[data-target="edit-password"]').click();
      check(width+' 隐藏后清空明文显示区域',!await p.locator('#edit-password-visible').isVisible()&&(await p.locator('#edit-password-visible').inputValue())===''&&(await p.locator('#edit-password').getAttribute('type'))==='password');
      await p.locator('.eye[data-target="edit-password"]').click();await p.locator('#edit-password-visible').fill(pw+'Z');
      check(width+' 可见密码可编辑并同步保存值',await p.locator('#edit-password').inputValue()===pw+'Z');
      await p.setViewportSize({width:320,height:900});
      await p.waitForFunction(()=>{const e=document.getElementById('edit-password-visible');return e.scrollHeight<=e.clientHeight+1;});
      check(width+' 改变窗口宽度后密码仍完整显示',await p.locator('#edit-password-visible').evaluate(e=>e.scrollWidth<=e.clientWidth+1&&e.scrollHeight<=e.clientHeight+1));
      await p.setViewportSize({width,height:900});
      await p.locator('#edit-password-visible').scrollIntoViewIfNeeded();
      await p.screenshot({path:screenshots+width+'-完整密码.png',animations:'disabled'});
      await p.locator('#edit-email').fill('demo.name+tag@163.com');await p.locator('#edit-email-suffix').click();
      check(width+' 后缀按钮文字及展开状态清晰',(await p.locator('#edit-email-suffix').textContent()).includes('选择邮箱后缀')&&(await p.locator('#edit-email-suffix').getAttribute('aria-expanded'))==='true');
      check(width+' 当前后缀被标识',await p.locator('[data-suffix="@163.com"]').getAttribute('aria-pressed')==='true');
      await p.locator('[data-suffix="@gmail.com"]').click();
      check(width+' 切换后缀保留完整账号且收起选项',await p.locator('#edit-email').inputValue()==='demo.name+tag@gmail.com'&&!await p.locator('#email-suffix-panel').isVisible()&&(await p.locator('#edit-email-suffix').getAttribute('aria-expanded'))==='false');
      await p.locator('#edit-save').click();await p.locator('#sheet-edit').waitFor({state:'hidden'});
      await p.locator('#list .entry-head').first().click();await p.locator('#list [data-act="edit"]').first().click();
      check(width+' 保存后重新编辑密码和邮箱保持一致',await p.locator('#edit-password').inputValue()===pw+'Z'&&await p.locator('#edit-email').inputValue()==='demo.name+tag@gmail.com');
      await p.locator('#sheet-edit .sheet-head [data-close]').click();
      await p.locator('#btn-add').click();await p.locator('#edit-rules-toggle').click();
      check(width+' 下次新增保留已成功使用的规则',await p.locator('#edit-gen-length').inputValue()==='64'&&await p.locator('#edit-gen-exclude').inputValue()==='aAbB2!');
      await p.locator('#edit-generate').click();await p.evaluate(()=>window.__vaultNativeLock());await p.locator('#screen-lock').waitFor({state:'visible'});
      check(width+' 锁定清空隐藏和可见密码',await p.locator('#edit-password').inputValue()===''&&await p.locator('#edit-password-visible').inputValue()==='');
      await p.locator('#pw1').fill('Quiet mountain river 937!');await p.locator('#lock-submit').click();await p.locator('#screen-main').waitFor({state:'visible'});
      await p.locator('#btn-more').click();
      check(width+' 功能区所有说明独立成行且标题更醒目',await p.locator('.menu-item').evaluateAll(items=>items.every(e=>{const n=e.querySelector('.mi-name'),d=e.querySelector('.mi-desc'),ns=getComputedStyle(n),ds=getComputedStyle(d);return ns.display==='block'&&ds.display==='block'&&parseFloat(ns.fontSize)>parseFloat(ds.fontSize)&&d.textContent.length<=18;})));
      check(width+' 更多页面无横向溢出',await noOverflow(p,'sheet-menu'));
      await p.screenshot({path:screenshots+width+'-更多功能.png',animations:'disabled'});
      await p.locator('[data-menu="security"]').click();await p.locator('#security-body .sec-sum').waitFor();
      check(width+' 安全中心先展示待处理事项',await p.locator('#security-body').evaluate(e=>e.querySelector('.sec-risk').compareDocumentPosition(e.querySelector('details'))&Node.DOCUMENT_POSITION_FOLLOWING));
      check(width+' 技术说明默认折叠',await p.locator('#security-body details').count()===4&&await p.locator('#security-body details[open]').count()===0);
      check(width+' 安全中心无横向溢出',await noOverflow(p,'sheet-security'));
      await p.screenshot({path:screenshots+width+'-安全中心.png',animations:'disabled'});
      await p.locator('[data-sec-nav="sheet-settings"]').first().click();await p.locator('#sheet-settings').waitFor({state:'visible'});
      check(width+' 待处理事项可直接进入设置',await p.locator('#sheet-settings').isVisible());
      check(width+' 设置入口标题与说明分两层',await p.locator('#set-export').evaluate(e=>{const b=e.querySelector('b').getBoundingClientRect(),d=e.querySelector('.sb-note').getBoundingClientRect();return d.top>=b.bottom;}));
      check(width+' 设置页面无横向溢出',await noOverflow(p,'sheet-settings'));
      await p.locator('#sheet-settings [data-back]').click();await p.locator('#sheet-security [data-back]').click();await p.locator('#sheet-menu .sheet-head [data-close]').click();
      for(const act of ['health','backup','archive','trash','theme']){
        await menu(p,act);check(width+' '+act+' 页面无横向溢出',await noOverflow(p,'sheet-'+act));
        await p.locator('#sheet-'+act+' [data-back]').click();await p.locator('#sheet-menu .sheet-head [data-close]').click();
      }
      await menu(p,'generator');await p.locator('#gen-symbols-text').fill('@');await p.locator('#gen-exclude').fill('0123456789');await p.locator('#gen-digits').uncheck();
      await p.locator('#gen-regen').click();const generated=await p.locator('#gen-result').textContent();
      check(width+' 独立生成器也遵守自定义规则',generated.length===18&&/^[A-Za-z@]+$/.test(generated)&&/@/.test(generated));
      check(width+' 独立生成器无横向溢出',await noOverflow(p,'sheet-generator'));
    }
    return {passed:results.filter(r=>r.passed).length,total:results.length,results};
  } catch(error) {return {passed:results.filter(r=>r.passed).length,total:results.length,error:String(error),results};}
  finally{for(const c of contexts)await c.close();}
}
