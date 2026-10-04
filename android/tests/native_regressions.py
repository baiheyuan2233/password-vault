"""Verify shipping DEX security invariants, including the original failures."""
import pathlib, sys, unittest, zipfile, xml.etree.ElementTree as ET
from dex_decode import Dex, axml
ANDROID = pathlib.Path(__file__).resolve().parents[1]
DEX_PATH = pathlib.Path(sys.argv.pop(1)) if len(sys.argv) > 1 else ANDROID / 'app/build/outputs/apk/release/app-release.apk'
if DEX_PATH.suffix.lower() == '.apk':
    with zipfile.ZipFile(DEX_PATH) as archive:
        DEX = Dex(archive.read('classes.dex'))
        MANIFEST = ET.fromstring(axml(archive.read('AndroidManifest.xml')).replace(
            '<manifest ', '<manifest xmlns:android="http://schemas.android.com/apk/res/android" ',1))
else:
    DEX = Dex(DEX_PATH)
    MANIFEST = None
CODE = {DEX.methods[i]: '\n'.join(DEX.disasm(c)) for i, _, c in DEX.defined}
APP = '\n'.join(body for name, body in CODE.items() if name.startswith('Lcom/tong/passwordvault/'))

class NativeRegressions(unittest.TestCase):
    maxDiff = 1000
    def test_predictive_back_is_explicitly_enabled_in_shipping_manifest(self):
        if MANIFEST is None:self.skipTest('Binary manifest requires an APK input')
        attr='{http://schemas.android.com/apk/res/android}enableOnBackInvokedCallback'
        application=MANIFEST.find('application')
        self.assertEqual(application.get(attr),'true',
                         'The platform Back callback must be enabled in the actual APK')
        activity=next(item for item in application.findall('activity')
                      if item.get('{http://schemas.android.com/apk/res/android}name','').endswith('MainActivity'))
        self.assertEqual(activity.get(attr),'true',
                         'The vault activity must not inherit an ambiguous Back default')
    def test_legacy_back_entry_cannot_fall_through_to_system_exit(self):
        body=CODE.get('Lcom/tong/passwordvault/MainActivity;->onBackPressed()V','')
        self.assertIn('->requestAppBack()V',body,
                      'The legacy Activity entry must use the same app navigation handler')
        self.assertNotIn('invoke-super',body,'Legacy fallback must not close the activity by default')
        self.assertNotIn('->finish()V',body,'Only the asynchronous confirmed page result may exit')
    def test_platform_back_registration_survives_activity_restart(self):
        def path(entry):
            visited=set();pending=[entry]
            while pending:
                name=pending.pop()
                if name in visited or name not in CODE:continue
                visited.add(name)
                pending.extend(target for target in CODE if target.startswith('Lcom/tong/passwordvault/')
                               and target in CODE[name])
            return '\n'.join(CODE[name] for name in visited)
        start=path('Lcom/tong/passwordvault/MainActivity;->onStart()V')
        stop=path('Lcom/tong/passwordvault/MainActivity;->onStop()V')
        self.assertIn('->registerOnBackInvokedCallback(',start,
                      'Returning from background must register Back for the current window')
        self.assertIn('->unregisterOnBackInvokedCallback(',stop,
                      'A stopped window must release its Back callback before registering anew')
    def test_both_android_back_routes_are_registered(self):
        # R8 renames AndroidX classes/methods. Follow the shipping dispatcher's
        # public getter and inspect its registration body instead of a source name.
        create=CODE['Lcom/tong/passwordvault/MainActivity;->onCreate(Landroid/os/Bundle;)V']
        getters=[name for name in DEX.methods if name.startswith(
            'Landroidx/activity/ComponentActivity;->getOnBackPressedDispatcher()')]
        self.assertEqual(len(getters),1,'The legacy system Back route must use the lifecycle dispatcher')
        self.assertIn(getters[0],create)
        dispatcher=getters[0].split(')')[-1]
        registrations=[name for name,body in CODE.items() if name.startswith(dispatcher+'->')
                       and 'Landroidx/activity/OnBackPressedDispatcher$LifecycleOnBackPressedCancellable;' in body]
        self.assertTrue(any(name in create for name in registrations),
                        'Activity creation must register a lifecycle-aware Back callback')
        callbacks_in_create=[name.split('->')[0] for name,body in CODE.items()
            if name.startswith('Lcom/tong/passwordvault/')
            and not name.startswith('Lcom/tong/passwordvault/MainActivity;')
            and ('->requestAppBack()V' in body or '->access$000(Lcom/tong/passwordvault/MainActivity;)V' in body)]
        self.assertTrue(any('new-instance' in line and kind in line
                            for kind in callbacks_in_create for line in create.splitlines()),
                        'Registered Back callback must route into the app navigation handler')
        self.assertToken('Landroid/window/OnBackInvokedDispatcher;->registerOnBackInvokedCallback')
        self.assertToken('Landroid/window/OnBackInvokedDispatcher;->unregisterOnBackInvokedCallback')
        self.assertIn('"exit"',DEX.strings,'Only the explicit page exit result may finish the activity')
        callbacks='\n'.join(body for name,body in CODE.items() if '->lambda$requestAppBack$' in name)
        self.assertTrue(callbacks,'Native back must wait for the asynchronous page result')
        self.assertIn('->documentSession:J',callbacks,'A previous document cannot finish the current activity')
        self.assertIn('->fromVault()Z',callbacks,'Back responses must come from the trusted vault document')
    def assertToken(self, token, message=''):
        self.assertTrue(token in APP, message or ('Shipping DEX is missing ' + token))
    def test_bridge_does_not_read_webview_on_js_thread(self):
        # The old method is reached by all eight privileged JavaScript bridge methods.
        gates = [body for name, body in CODE.items() if '->fromVault()' in name]
        self.assertTrue(gates, 'The bridge must retain an origin gate')
        self.assertNotIn('Landroid/webkit/WebView;->getUrl()', '\n'.join(gates),
                         'Bridge origin check calls UI-only getUrl on the JavaScript thread')

    def test_aes_key_info_uses_secret_key_factory(self):
        self.assertToken('Ljavax/crypto/SecretKeyFactory;->getKeySpec',
                      'AES KeyInfo introspection requires SecretKeyFactory')
        self.assertFalse('Ljava/security/KeyFactory;->getKeySpec' in APP)

    def test_android_export_has_document_writer(self):
        self.assertToken('android.intent.action.CREATE_DOCUMENT',
                      'APK must implement an explicit system file-save workflow')
        self.assertToken('Landroid/content/ContentResolver;->openOutputStream')
        self.assertTrue(any('->saveFile(' in name for name in CODE),
                        'The JavaScript export bridge is missing')

    def test_native_sensitive_clipboard(self):
        self.assertToken('android.content.extra.IS_SENSITIVE')
        self.assertToken('Landroid/content/ClipboardManager;->clearPrimaryClip')

    def test_no_key_creation_with_disabled_auth_fallback(self):
        self.assertFalse(any('->tryMakeKey(ZZ)' in name for name in CODE),
                         'Old boolean fallback silently creates an unauthenticated AES key')
        self.assertToken('setUserAuthenticationRequired(Z)')

    def test_weak_biometrics_are_not_advertised(self):
        ready = '\n'.join(body for name, body in CODE.items()
                          if '->biometricLevel()' in name or '->biometricReady()' in name)
        self.assertTrue(ready)
        self.assertNotIn('#255', ready, 'Class 2 biometrics cannot unlock an auth-bound CryptoObject')

    def test_lock_can_cancel_biometric_prompt_without_deleting_enrollment(self):
        bridge = 'Lcom/tong/passwordvault/MainActivity$Bridge;->bioCancel()V'
        annotated = [DEX.methods[index] for index, annotation in DEX.annotations
                     if annotation == 'Landroid/webkit/JavascriptInterface;']
        self.assertIn(bridge, annotated, 'Lock must have a callable native biometric cancellation bridge')
        self.assertIn('->runOnUiThread(', CODE.get(bridge, ''), 'Biometric cancellation must run on the UI thread')
        entries = [bridge] + [name for name in CODE if '->lambda$bioCancel$' in name]
        self.assertGreater(len(entries), 1, 'Cancellation must retain the posted document-session check')
        visited = set()
        pending = entries[:]
        while pending:
            name = pending.pop()
            if name in visited:
                continue
            visited.add(name)
            pending.extend(callee for callee in CODE
                           if callee.startswith('Lcom/tong/passwordvault/') and callee in CODE[name])
        path = '\n'.join(name + '\n' + CODE[name] for name in visited)
        self.assertIn('->fromVault()Z', path, 'Cancellation must require the trusted origin')
        self.assertIn('->documentSession:J', path, 'Cancellation must check the current document session')
        self.assertIn('->cancelBioPrompt()V', path, 'Cancellation must invalidate the active operation')
        self.assertNotIn('->dropBioKey()V', path, 'Locking must preserve enrolled biometric credentials')
        cancellation = CODE['Lcom/tong/passwordvault/MainActivity;->cancelBioPrompt()V']
        self.assertIn('iput-wide', cancellation)
        self.assertIn('->bioOperation:J', cancellation, 'Cancelled prompts must become stale')
        self.assertIn('->clearBioPending()V', cancellation, 'Cancellation must clear pending secret material')

if __name__ == '__main__':
    unittest.main(verbosity=2)
