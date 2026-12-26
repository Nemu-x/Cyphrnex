/* Install support for the demo only. No credentials or vault payloads are cached. */
let pendingInstall=null;
window.addEventListener('beforeinstallprompt', e=>{e.preventDefault();pendingInstall=e});
window.addEventListener('appinstalled',()=>{pendingInstall=null;toast('Cyphrnex demo installed')});
async function requestPWAInstall(){
  if(pendingInstall){
    try{await pendingInstall.prompt();const result=await pendingInstall.userChoice;toast(result.outcome==='accepted'?'Installation accepted':'Installation dismissed')}catch{toast('Use your browser menu to install the demo')}finally{pendingInstall=null}
    return;
  }
  const direct=location.protocol==='file:';
  modal('Install Cyphrnex', '<p class="notice">'+(direct?'This single HTML file is a portable preview. Serve the source archive over HTTPS or localhost to enable PWA installation.':'Use your browser’s install or add-to-home-screen option if available.')+'</p><div class="setting"><div><b>Android</b><div class="desc">Open the browser menu and choose Install app or Add to Home screen.</div></div></div><div class="setting"><div><b>iOS / iPadOS</b><div class="desc">Use the browser’s Share menu and choose Add to Home Screen.</div></div></div>',button('Close','closeModal'));
}
if(location.protocol!=='file:'&&isSecureContext&&'serviceWorker' in navigator){
  navigator.serviceWorker.register('./sw.js').catch(e=>console.warn('Demo offline shell registration unavailable',e));
}
