async (page) => {
  const contexts=[],results=[];
  const base='http://127.0.0.1:8765/index.html';
  const check=(name,passed,detail)=>{results.push({name,passed:!!passed,detail});if(!passed)throw Error(name);};
  const nativeBackCommand="(function(){if(typeof window.__vaultBack!=='function')return 'unavailable';return window.__vaultBack()===false?'exit':'handled';})()";
  async function back(p){const result=await p.evaluate(code=>(0,eval)(code),nativeBackCommand);return result==='exit'?false:result==='handled'?true:undefined;}
  const pw='Back navigation master 927!';
  try {
    const c=await page.context().browser().newContext({serviceWorkers:'block',viewport:{width:390,height:844}});contexts.push(c);
    await c.addInitScript(()=>localStorage.setItem('pwvault.settings.v3',JSON.stringify({welcomed:true,guideSeen:true,autolock:0,lockOnHide:0,snapshot:0})));
    const p=await c.newPage();await p.goto(base);await p.locator('#pw1').fill(pw);await p.locator('#pw2').fill(pw);await p.locator('#lock-submit').click();await p.locator('#screen-main').waitFor({state:'visible'});
    check('主页面首次返回停留在应用',await back(p)===true);
    check('退出提示出现在屏幕中央',await p.locator('#exit-prompt').isVisible()&&await p.locator('#exit-prompt').evaluate(e=>{const r=e.getBoundingClientRect();return Math.abs((r.left+r.right)/2-innerWidth/2)<2&&Math.abs((r.top+r.bottom)/2-innerHeight/2)<2;}));
    await p.screenshot({path:'./screenshots/01-再按一次退出.png',animations:'disabled'});
    check('三秒内第二次返回才允许退出',await back(p)===false);
    check('确认退出后清掉提示',!await p.locator('#exit-prompt').isVisible());
    await back(p);await p.locator('#screen-main h1').click();
    check('点击其他区域立即取消提示',!await p.locator('#exit-prompt').isVisible());
    check('点击取消后的返回重新开始确认',await back(p)===true);
    await p.waitForTimeout(2100);
    check('提示持续显示至三秒窗口内',await p.locator('#exit-prompt').isVisible());
    await p.locator('#exit-prompt').waitFor({state:'hidden',timeout:4500});
    check('三秒超时后提示自动消失',!await p.locator('#exit-prompt').isVisible());
    check('超时后再返回不会直接退出',await back(p)===true);
    await p.locator('#btn-more').click();
    check('点击操作区域取消提示并正常打开功能页',!await p.locator('#exit-prompt').isVisible()&&await p.locator('#sheet-menu').isVisible());
    await p.locator('[data-menu="settings"]').click();await p.locator('#set-security-entry').click();
    check('安全中心返回设置',await back(p)===true&&await p.locator('#sheet-settings').isVisible()&&!await p.locator('#sheet-security').isVisible());
    check('设置返回功能页',await back(p)===true&&await p.locator('#sheet-menu').isVisible());
    check('功能页返回主页面且不启动退出确认',await back(p)===true&&!await p.locator('#sheet-menu').isVisible()&&!await p.locator('#exit-prompt').isVisible());
    await p.locator('#btn-more').click();await p.locator('[data-menu="settings"]').click();await p.locator('#set-changepw').click();
    await p.locator('#mp-pw1').fill('cancelled master value 927!');
    check('修改密码弹窗先取消并留在设置',await back(p)===true&&await p.locator('#sheet-settings').isVisible()&&!await p.locator('#sheet-masterpw').isVisible());
    check('返回清空取消的主密码输入',await p.locator('#mp-pw1').inputValue()==='');
    await p.locator('#set-wipe').click();
    check('确认框的返回等于取消而非退设置',await back(p)===true&&await p.locator('#sheet-settings').isVisible()&&!await p.locator('#sheet-confirm').isVisible());
    check('取消删除后原密码箱仍在',await p.evaluate(()=>!!localStorage.getItem('pwvault.blob.v1')));
    await back(p);await back(p);await p.locator('#btn-add').click();await p.locator('#edit-title').fill('返回验证账号');await p.locator('#edit-password').fill('Unsaved account secret 942!');
    check('新增页面返回主页面',await back(p)===true&&!await p.locator('#sheet-edit').isVisible());
    check('返回后清空未保存编辑内容',await p.locator('#edit-password').inputValue()===''&&await p.locator('#edit-title').inputValue()==='');
    check('取消的新增没有写入记录',!(await p.locator('#list').textContent()).includes('返回验证账号'));
    await p.locator('#btn-add').click();await p.locator('#edit-title').fill('已保存账号');await p.locator('#edit-password').fill('Saved account password 942!');await p.locator('#edit-save').click();await p.locator('#sheet-edit').waitFor({state:'hidden'});await p.locator('#list .entry-head').first().click();
    check('展开的记录先收起再允许主页面退出确认',await back(p)===true&&await p.locator('#list .entry.open').count()===0&&!await p.locator('#exit-prompt').isVisible());
    await back(p);await p.evaluate(()=>window.__vaultBackground());
    check('进入后台取消退出等待',!await p.locator('#exit-prompt').isVisible());
    await p.evaluate(()=>window.__vaultForeground());check('回到应用后重新确认退出',await back(p)===true);
    await p.evaluate(()=>window.__vaultNativeLock());await p.locator('#screen-lock').waitFor({state:'visible'});
    check('锁定会清除未完成的退出提示',!await p.locator('#exit-prompt').isVisible());
    await p.locator('#pw1').fill(pw);await p.locator('#lock-submit').click();await p.locator('#screen-main').waitFor({state:'visible'});
    await p.evaluate(()=>document.getElementById('mask').classList.remove('hidden'));
    check('处理数据时返回不会退出',await back(p)===true&&!await p.locator('#exit-prompt').isVisible());
    await p.evaluate(()=>document.getElementById('mask').classList.add('hidden'));
    await back(p);await p.locator('#exit-prompt').click();
    check('点击提示本身也取消退出等待',!await p.locator('#exit-prompt').isVisible()&&await back(p)===true);
    return {passed:results.filter(r=>r.passed).length,total:results.length,results};
  }catch(error){return {passed:results.filter(r=>r.passed).length,total:results.length,error:String(error),results};}
  finally{for(const c of contexts)await c.close();}
}
