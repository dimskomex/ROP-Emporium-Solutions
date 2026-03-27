file ./write4
b pwnme
catch signal
display/20i $rip-10
display/10x $rsp-5

r < payload
