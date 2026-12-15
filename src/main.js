const {app,BrowserWindow,ipcMain,Tray,Menu,Notification,dialog,nativeImage}=require('electron');
const path=require('path'),fs=require('fs'),net=require('net'),{execFile}=require('child_process');
const J=f=>path.join(app.getPath('userData'),f);
const rd=(f,d)=>{try{return JSON.parse(fs.readFileSync(J(f),'utf8'))}catch{return d}};
const wr=(f,v)=>{fs.mkdirSync(path.dirname(J(f)),{recursive:true});fs.writeFileSync(J(f),JSON.stringify(v))};
let win=null,tray=null,quitting=false,ST={tray:true,autostart:false};
const PS=`$e=@();try{$e+=Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625,4720,4732;StartTime=(Get-Date).AddHours(-24)} -MaxEvents 300 -ErrorAction Stop}catch{};try{$e+=Get-WinEvent -FilterHashtable @{LogName='System';Id=7045;StartTime=(Get-Date).AddHours(-24)} -MaxEvents 50 -ErrorAction Stop}catch{};if($e.Count -eq 0){'[]'}else{$e|Select-Object Id,@{n='t';e={$_.TimeCreated.ToString('o')}},@{n='m';e={($_.Message -split [char]10)[0]}},MachineName|ConvertTo-Json -Compress}`;
const SCR={collect:PS,
net:`$p=@{};Get-Process|ForEach-Object{$p[$_.Id]=$_.ProcessName};@(Get-NetTCPConnection|Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,@{n='st';e={$_.State.ToString()}},OwningProcess,@{n='proc';e={$p[[int]$_.OwningProcess]}})|ConvertTo-Json -Compress`,
adapters:`@(Get-NetAdapterStatistics|Select-Object Name,ReceivedBytes,SentBytes)|ConvertTo-Json -Compress`,
procs:`@(Get-CimInstance Win32_Process|Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine)|ConvertTo-Json -Compress`};
for(const n of ['posture','dns','logons','fwlog','fwenable','events'])SCR[n]=fs.readFileSync(path.join(__dirname,n+'.ps1'),'utf8');
const runPS=(name,t=30000)=>new Promise((res,rej)=>{
  if(!SCR[name])return rej(new Error('Unknown query'));
  if(process.platform!=='win32')return rej(new Error('Available on Windows only.'));
  execFile('powershell.exe',['-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(SCR[name],'utf16le').toString('base64')],{timeout:t,maxBuffer:64e6},(e,so)=>e?rej(e):res({stdout:so}));
});
ipcMain.handle('load',()=>rd('store.json',{}));
ipcMain.handle('save',(_,d)=>{wr('store.json',d);return true});
ipcMain.handle('collect',()=>runPS('collect',60000));
ipcMain.handle('ps',(_,n)=>runPS(String(n)));
ipcMain.handle('analyze',async(_,prompt,model)=>{
  model=/^[\w.:\/-]{1,60}$/.test(model||'')?model:(process.env.SENTINEL_MODEL||'llama3.1');let r;
  try{r=await fetch('http://127.0.0.1:11434/api/generate',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({model,prompt:String(prompt).slice(0,20000),stream:false,format:'json'})})}
  catch{throw new Error('Ollama is not running on localhost:11434. Install Ollama and run: ollama pull '+model)}
  if(!r.ok)throw new Error('Ollama returned '+r.status+'. Pull the model with: ollama pull '+model);
  return JSON.parse((await r.json()).response);
});
const applyLogin=()=>app.setLoginItemSettings({openAtLogin:!!ST.autostart,args:['--hidden']});
ipcMain.handle('settings:get',()=>ST);
ipcMain.handle('settings:set',(_,s)=>{ST={tray:!!s.tray,autostart:!!s.autostart};wr('settings.json',ST);applyLogin();return ST});
ipcMain.handle('notify',(_,t,b)=>{if(Notification.isSupported()){const n=new Notification({title:String(t).slice(0,80),body:String(b).slice(0,200)});n.on('click',show);n.show()}return true});
ipcMain.handle('report',async(_,html,name)=>{
  const r=await dialog.showSaveDialog(win,{defaultPath:String(name).replace(/[^\w.-]/g,'_')+'.html',filters:[{name:'HTML report',extensions:['html']}]});
  if(r.canceled||!r.filePath)return false;fs.writeFileSync(r.filePath,String(html));return true;
});
const PRIV=/^(10\.|192\.168\.|127\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|22[4-9]\.|2[3-5]\d\.|0\.|::1$|fe80|f[cd]|::$)/i;
ipcMain.handle('fw',async(_,op,ip)=>{
  ip=String(ip||'');if(!net.isIP(ip))throw new Error('Not a valid IP address.');
  if(process.platform!=='win32')throw new Error('Available on Windows only.');
  const name='SentinelShield block '+ip;
  const nsh=a=>new Promise((res,rej)=>execFile('netsh',a,{timeout:15000},(e,so,se)=>e?rej(new Error((String(so||se||e.message)).trim().slice(0,200)||'netsh failed')):res()));
  if(op==='block'){
    if(PRIV.test(ip))return{ok:false,msg:'Refused: private, loopback and reserved addresses are never blocked.'};
    const r=await dialog.showMessageBox(win,{type:'warning',buttons:['Cancel','Block address'],defaultId:0,cancelId:0,message:'Block '+ip+'?',detail:'This adds Windows Firewall rules that block all inbound and outbound traffic with this address. It needs administrator rights. You can undo it from the Response page.'});
    if(r.response!==1)return{ok:false,msg:'Cancelled'};
    await nsh(['advfirewall','firewall','add','rule','name='+name,'dir=in','action=block','remoteip='+ip]);
    await nsh(['advfirewall','firewall','add','rule','name='+name,'dir=out','action=block','remoteip='+ip]);
    return{ok:true};
  }
  if(op==='unblock'){try{await nsh(['advfirewall','firewall','delete','rule','name='+name])}catch(e){if(!/No rules match/i.test(e.message))throw e}return{ok:true}}
  throw new Error('Unknown action');
});
function show(){if(!win)return;win.show();win.focus()}
function create(hidden){
  win=new BrowserWindow({width:1280,height:800,minWidth:900,minHeight:600,show:!hidden,backgroundColor:'#000000',autoHideMenuBar:true,title:'SentinelShield',icon:path.join(__dirname,'icon.png'),webPreferences:{preload:path.join(__dirname,'preload.js'),contextIsolation:true,sandbox:true,nodeIntegration:false}});
  win.webContents.setWindowOpenHandler(()=>({action:'deny'}));
  win.webContents.on('will-navigate',e=>e.preventDefault());
  win.on('close',e=>{if(!quitting&&ST.tray){e.preventDefault();win.hide()}});
  win.loadFile(path.join(__dirname,'index.html'));
}
if(!app.requestSingleInstanceLock())app.quit();else{
  app.on('second-instance',show);
  app.on('before-quit',()=>{quitting=true});
  app.whenReady().then(()=>{
    ST=Object.assign(ST,rd('settings.json',{}));applyLogin();
    create(process.argv.includes('--hidden')&&ST.tray);
    tray=new Tray(nativeImage.createFromPath(path.join(__dirname,'icon.png')).resize({width:16,height:16}));
    tray.setToolTip('SentinelShield is monitoring this PC');
    tray.setContextMenu(Menu.buildFromTemplate([{label:'Open SentinelShield',click:show},{label:'Quit',click:()=>app.quit()}]));
    tray.on('click',show);
  });
  app.on('window-all-closed',()=>{if(quitting||!ST.tray)app.quit()});
}
