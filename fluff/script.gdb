file ./fluff
# break *0x400628
# break *0x400639
break print_file
display/20i $rip-10
r < payload
