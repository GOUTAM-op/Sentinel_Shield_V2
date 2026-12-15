const {contextBridge,ipcRenderer:i}=require('electron');
contextBridge.exposeInMainWorld('api',{load:()=>i.invoke('load'),save:d=>i.invoke('save',d),collect:()=>i.invoke('collect'),ps:n=>i.invoke('ps',n),analyze:(p,m)=>i.invoke('analyze',p,m),
 settings:{get:()=>i.invoke('settings:get'),set:s=>i.invoke('settings:set',s)},notify:(t,b)=>i.invoke('notify',t,b),fw:(o,ip)=>i.invoke('fw',o,ip),saveReport:(h,n)=>i.invoke('report',h,n)});
