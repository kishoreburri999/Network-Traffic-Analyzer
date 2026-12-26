import ipaddress
import pandas as pd

COLUMNS=['timestamp','source_ip','destination_ip','destination_port','protocol','bytes','action','event_type']
ALERT_COLUMNS=['rule','severity','source_ip','target','first_seen','count','evidence']

def validate(df):
    missing=[c for c in COLUMNS if c not in df.columns]
    if missing: raise ValueError('Missing columns: '+', '.join(missing))
    if df.empty: raise ValueError('No events in CSV')
    df=df.copy()
    df['timestamp']=pd.to_datetime(df.timestamp,utc=True,errors='coerce')
    for col in ['bytes','destination_port']:
        df[col]=pd.to_numeric(df[col],errors='coerce')
    if df[['timestamp','bytes','destination_port']].isna().any().any(): raise ValueError('Invalid timestamp, bytes or port')
    if ((df.bytes<0)|(df.destination_port<0)|(df.destination_port>65535)|(df.destination_port%1!=0)).any(): raise ValueError('Invalid bytes or port range')
    for col in ['source_ip','destination_ip']:
        for value in df[col]:
            try: ipaddress.ip_address(str(value))
            except ValueError: raise ValueError('Invalid '+col+': '+str(value))
    df.destination_port=df.destination_port.astype(int)
    for col in ['protocol','action','event_type']: df[col]=df[col].astype(str).str.lower()
    return df.sort_values('timestamp').reset_index(drop=True)

def detect(df,scan_ports=8,auth_failures=5,window_minutes=5,outbound_bytes=5000000,dns_requests=8):
    alerts=[]; window=pd.Timedelta(minutes=window_minutes)
    def add(rule,severity,src,dst,start,count,evidence):
        alerts.append({'rule':rule,'severity':severity,'source_ip':src,'target':dst,'first_seen':str(start),'count':int(count),'evidence':evidence})
    def find_window(group,condition):
        group=group.sort_values('timestamp')
        for t in group.timestamp:
            part=group[(group.timestamp>=t)&(group.timestamp<t+window)]
            if condition(part): return t,part
        return None,None
    for (src,dst),g in df.groupby(['source_ip','destination_ip']):
        t,part=find_window(g,lambda x:x.destination_port.nunique()>=scan_ports)
        if part is not None: add('Possible port scan','High',src,dst,t,part.destination_port.nunique(),'Multiple distinct destination ports')
    failed=df[(df.event_type=='auth_failure')|(df.action=='failed_login')]
    for (src,dst),g in failed.groupby(['source_ip','destination_ip']):
        t,part=find_window(g,lambda x:len(x)>=auth_failures)
        if part is not None: add('Repeated authentication failures','Medium',src,dst,t,len(part),'Failed authentication events')
    # Byte count is per CSV row. Requires accurate directional flow telemetry for operational use.
    for (src,dst),g in df[(df.action=='allowed') & (df.destination_port!=53)].groupby(['source_ip','destination_ip']):
        t,part=find_window(g,lambda x:x.bytes.sum()>=outbound_bytes)
        if part is not None: add('Large allowed transfer','High',src,dst,t,len(part),f'{int(part.bytes.sum())} bytes in window; direction not independently verified')
    dns=df[df.destination_port==53]
    for (src,dst),g in dns.groupby(['source_ip','destination_ip']):
        t,part=find_window(g,lambda x:len(x)>=dns_requests)
        if part is not None: add('High DNS request volume','Medium',src,dst,t,len(part),'High volume of port 53 events; query content unavailable')
    # Unusual port policy: non-standard destination ports outside allowlist, not inherently malicious.
    common={20,21,22,25,53,80,110,123,135,137,138,139,143,389,443,445,465,587,636,993,995,1433,3306,3389,5432,5985,5986,8080,8443}
    unusual=df[(df.action=='allowed') & (~df.destination_port.isin(common))]
    for (src,dst),g in unusual.groupby(['source_ip','destination_ip']):
        ports=sorted(g.destination_port.unique().tolist())
        add('Unusual allowed destination port','Low',src,dst,g.timestamp.min(),len(g),'Ports: '+', '.join(map(str,ports[:12])))
    return pd.DataFrame(alerts,columns=ALERT_COLUMNS)
