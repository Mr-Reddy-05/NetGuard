total_bytes = 0
Total_packets = 0

for each in packets:
    total_bytes += each["length"]
    Total_packets += 1

print(f"Average packet size: {total_bytes / Total_packets if Total_packets > 0 else 0} bytes")