from pathlib import Path
import pandas as pd
import streamlit as st
from detector import validate,detect
st.set_page_config(page_title='Network Traffic SOC Analyzer Enhanced',page_icon='🛡️',layout='wide')
st.title('🛡️ Network Traffic SOC Analyzer | Enhanced')
st.caption('Offline CSV-based security triage. Alerts are heuristics, not proof of malicious activity.')
st.sidebar.header('Detection settings')
scan=st.sidebar.slider('Unique ports per window',3,30,8)
auth=st.sidebar.slider('Failed logins per window',2,20,5)
minutes=st.sidebar.slider('Window in minutes',1,60,5)
large=st.sidebar.number_input('Large transfer threshold (bytes)',min_value=100000,max_value=1000000000,value=5000000,step=100000)
dns=st.sidebar.slider('DNS events per window',3,50,8)
upload=st.file_uploader('Upload network events CSV',type=['csv'])
if upload is None:
    st.info('Showing synthetic sample events. Upload your own authorized CSV to analyze.')
    upload=Path(__file__).parent/'sample_data'/'network_events.csv'
try:
    df=validate(pd.read_csv(upload))
    alerts=detect(df,scan,auth,minutes,large,dns)
except (ValueError,UnicodeError,pd.errors.ParserError) as exc:
    st.error(str(exc));st.stop()
a,b,c=st.columns(3)
a.metric('Events',len(df));b.metric('Source IPs',df.source_ip.nunique());c.metric('Alerts',len(alerts))
st.subheader('Detection alerts')
st.dataframe(alerts,hide_index=True,use_container_width=True)
st.download_button('Download alerts CSV',alerts.to_csv(index=False),file_name='alerts.csv',mime='text/csv')
st.subheader('Protocol activity')
st.bar_chart(df.groupby('protocol').size())
st.subheader('Raw event review')
st.dataframe(df,hide_index=True,use_container_width=True)
st.caption('Large transfers are not necessarily outbound: direction depends on your log source. DNS volume is not DNS tunneling detection.')
