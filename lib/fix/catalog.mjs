/* VeloDesk Fix: the ONE source of truth for the repair list.
   Generated from this file by `node tools/build-fix.mjs`:
     - the fix table inside public/fix/VeloDesk-Agent.ps1
     - public/fix/catalog.js          (browser: manual commands, admin flags, agent hash)
     - netlify/functions/_catalog.js  (server: allowed fixIds and triage hints)
   `cmd` is shown to the user AND is the exact text the agent executes (the agent builds its script block from this string).
   Do not add fixes without an explicit decision: this list is intentionally small and reviewed. */
export const CATALOG = [
 { id:"dns", admin:true, risk:"low", reversible:true,
   desc:"Clear the DNS cache", cmd:"ipconfig /flushdns",
   when:"sites don't load but connection exists" },
 { id:"network", admin:true, risk:"high", reversible:false,
   desc:"Renew the network connection (you may disconnect for a few seconds; restart afterwards)",
   cmd:"ipconfig /release; ipconfig /renew; ipconfig /flushdns; netsh winsock reset",
   when:"no connection/adapter/gateway problems" },
 { id:"slow", admin:false, risk:"medium", reversible:false,
   desc:"Delete temporary files in your own TEMP folder", cmd:'Remove-Item "$env:TEMP\\*" -Recurse -Force',
   when:"high usage/low disk space/temp files" },
 { id:"audio", admin:true, risk:"low", reversible:true,
   desc:"Restart the Windows audio service", cmd:"Restart-Service Audiosrv -Force",
   when:"audio service/no sound" },
 { id:"explorer", admin:false, risk:"low", reversible:true,
   desc:"Restart the Windows desktop and taskbar (files are not touched)", cmd:"Stop-Process -Name explorer -Force",
   when:"frozen taskbar/desktop" },
 { id:"sfc", admin:true, risk:"low", reversible:true,
   desc:"Scan and repair damaged Windows system files (10-20 minutes)", cmd:"sfc /scannow",
   when:"crashes/blue screens/corrupt files" },
 { id:"printer", admin:true, risk:"medium", reversible:false,
   desc:"Restart the print service and clear stuck print jobs",
   cmd:'Stop-Service Spooler -Force; Remove-Item "$env:windir\\System32\\spool\\PRINTERS\\*" -Force; Start-Service Spooler',
   when:"stuck print jobs" },
 { id:"update", admin:true, risk:"low", reversible:true,
   desc:"Restart the Windows Update services", cmd:"Restart-Service wuauserv -Force; Restart-Service bits -Force",
   when:"Windows Update stuck" },
];
export const IDS = CATALOG.map(f => f.id);
export const byId = Object.fromEntries(CATALOG.map(f => [f.id, f]));
/* Same sentence the triage prompt has always contained, now generated. */
export const hints = () => CATALOG.map(f => `${f.id}=${f.when}`).join("; ") + ".";
