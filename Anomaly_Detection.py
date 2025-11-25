import pandas as pd 
import numpy as np 
import streamlit as st
import joblib 
import seaborn as sns 

#load the data and model 

data = pd.read_csv('network_security_1.csv')
model  = joblib.load('Anomaly_Detections.joblib')

#Title and header
with st.container():
    st.title("Network Security Anomaly Detection")

st.dataframe(data)

packet_size = st.slider('Packet Size',0.000)
inter_arrival_time = st.slider('Inter Arrival Time', 0.0)
src_port = st.number_input('Src Port', 0)
dst_port = st.number_input('DST Port', 0)
packet_count_5s = st.number_input('Packet Count 5s', 0)
spectral_entropy = st.number_input('Sprectral Entropy', 0)
frequency_band_energy = st.number_input('Frequency Band Energy', 0)

#Converting true and false into 0 and 1

Protocol_type_TCP  = {
    'True':1, 
    'False':0
} 

Protocol_type_UDP = {
    'True':1,
    'False':0
}

Src_ip_12 = {
    'True':1,
    'False':0
}

Src_ip_13 = {
    'True':1,
    'False':0
}

Dst_ip_15 = {
    'True':1,
    'False':0
}

Dst_ip_16 = {
    'True':1,
    'False':0
}
Tcp_flags_FIN = {
    'True':1,
    'False':0
}
Tcp_flags_SYN = {
    'True':1, 
    'False':0
}
Tcp_flags_SYN_ACK = {
    'True':1, 
    'False':0
}

#adding the true false into the input data


protocol_type_TCP = st.selectbox('Protocol Type Tcp', list(Protocol_type_TCP.keys()))

protocol_type_UDP = st.selectbox('Protocol Type Ucp', list(Protocol_type_UDP.keys()))

src_ip_12 = st.selectbox('SRC Ip 12', list(Src_ip_12.keys()))

src_ip_13 = st.selectbox('SRC Ip 14', list(Src_ip_13.keys()))

dst_ip_15 = st.selectbox('DST IP 15', list(Dst_ip_15.keys()))

dst_ip_16 = st.selectbox('Dst IP 16', list(Dst_ip_16.keys()))

tcp_flags_FIN = st.selectbox('TCP Flags FIN', list(Tcp_flags_FIN.keys()))

tcp_flags_SYN = st.selectbox('TCP Flags SYN', list(Tcp_flags_SYN.keys()))

tcp_flags_SYN_ACK = st.selectbox('TCP Flags FIN-ACK', list(Tcp_flags_SYN_ACK.keys()))


#converting True False into 0 and 1

if st.button('Check'):
       protocol_type_TCP_val = Protocol_type_TCP[protocol_type_TCP]
       protocol_type_UDP_val = Protocol_type_UDP[protocol_type_UDP]
       src_ip_12_val = Src_ip_12[src_ip_12]
       src_ip_13_val = Src_ip_13[src_ip_13]
       dst_ip_15_val = Dst_ip_15[dst_ip_15]
       dst_ip_16_val = Dst_ip_16[dst_ip_16]
       tcp_flags_FIN_val = Tcp_flags_FIN[tcp_flags_FIN]
       tcp_flags_SYN_val = Tcp_flags_SYN[tcp_flags_SYN]
       tcp_flags_SYN_ACK_val = Tcp_flags_SYN_ACK[tcp_flags_SYN_ACK]

       input_data = np.array([[packet_size, inter_arrival_time, src_port, dst_port, packet_count_5s, spectral_entropy, frequency_band_energy,
                              protocol_type_TCP_val, protocol_type_UDP_val, src_ip_12_val, src_ip_13_val, dst_ip_15_val, dst_ip_16_val, tcp_flags_FIN_val, tcp_flags_SYN_val, tcp_flags_SYN_ACK_val
                              ]])
       
       prediction  = model.predict(input_data)

       if prediction == 1:
             st.success("Its an Anomaly")
       else:
        st.success("Its not a Anomaly")      

#charts and Graphs