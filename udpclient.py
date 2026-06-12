import socket
import struct
import time
import random
import sys
import logging
import pandas as pd

#报文协议定义
FLAG_SYN = 1      # 握手请求
FLAG_SYNACK = 2   # 握手确认
FLAG_ACK = 3      # 纯确认（第三次握手）
FLAG_DATA = 4     # 数据包
FLAG_DATACK = 5   # 对数据的确认（ACK）

HEADER_FORMAT = '!B I I H H B'  #flag, seq, ack, length, student_id, reserved
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)#14字节

STUDENT_ID = 2219 ^ 0x5A3C  # 0x5297

# 可调参数
TOTAL_PACKETS = 30       # 要发送的数据包总数
DATA_SIZE = 80           # 每个数据包的字节数
WINDOW_SIZE = 5          # 发送窗口大小
INITIAL_TIMEOUT = 0.3    # 初始超时300ms

#日志
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s.%(msecs)03d - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S',
    handlers=[
        logging.FileHandler('run_log.txt', mode='w'),
        logging.StreamHandler(sys.stdout)
    ]
)

logger = logging.getLogger(__name__)

#构造报文
def make_packet(flag, seq, ack, data=b'', student_id=0):
    length = len(data)
    header = struct.pack(HEADER_FORMAT, flag, seq, ack, length, student_id, 0)
    return header + data

#解析报文
def parse_packet(packet):
    header = packet[:HEADER_SIZE]
    flag, seq, ack, length, student_id, reserved = struct.unpack(HEADER_FORMAT, header)
    data = packet[HEADER_SIZE:HEADER_SIZE+length]
    return flag, seq, ack, length, student_id, data


class UDPClient:
    def __init__(self, server_ip, server_port):
        self.server_addr = (server_ip, server_port)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(INITIAL_TIMEOUT)

        self.send_times = {}      #最近发送时间
        self.rtt_list = []        #存储所有测得的RTT
        self.timeout = INITIAL_TIMEOUT

        # 统计数据
        self.total_sent = 0       #实际发送的数据包次数
        self.base = 1 #滑动窗口的第一个数据包序号
        self.next_seq = 1 #下一个要发送的数据包序号

    #自适应调整超时时间
    def update_timeout(self):
        if len(self.rtt_list) == 0:
            self.timeout = INITIAL_TIMEOUT
        else:
            avg_rtt_ms = sum(self.rtt_list) / len(self.rtt_list)
            avg_rtt_ms = max(avg_rtt_ms, 0.01)
            self.timeout = max(0.001, min(2.0, avg_rtt_ms * 5 / 1000.0))

    #三次握手
    def connect(self):
        client_isn = random.randint(1, 10000)
        syn_pkt = make_packet(FLAG_SYN, client_isn, 0, student_id=STUDENT_ID)
        logger.info(f"[握手] 发送 SYN, seq={client_isn}")

        #重传SYN直到收到SYNACK
        while True:
            self.sock.sendto(syn_pkt, self.server_addr)
            try:
                data, _ = self.sock.recvfrom(2048)
                flag, seq, ack, _, _, _ = parse_packet(data)
                if flag == FLAG_SYNACK and ack == client_isn + 1:
                    logger.info(f"[握手] 收到 SYNACK, seq={seq}, ack={ack}")
                    server_isn = seq
                    break
            except socket.timeout:
                logger.warning("[握手] SYN 超时，重传SYN")
                continue

        #发送ACK
        ack_pkt = make_packet(FLAG_ACK, client_isn + 1, server_isn + 1)
        self.sock.sendto(ack_pkt, self.server_addr)
        logger.info(f"[握手] 发送 ACK, seq={client_isn+1}, ack={server_isn+1}")

    #超时重传
    def handle_timeout(self):
        logger.warning("[超时] 触发重传")
        for i in range(self.base, self.next_seq):
            start = (i - 1) * DATA_SIZE
            end = i * DATA_SIZE - 1
            logger.info(f"[重传] 重传第{i}个（第{start}~{end}字节）数据包")
            # 重传
            data = i.to_bytes(2, 'big') + b'\x00' * (DATA_SIZE - 2)
            pkt = make_packet(FLAG_DATA, i, 0, data=data)
            self.sock.sendto(pkt, self.server_addr)
            self.send_times[i] = time.time()
            self.total_sent += 1

    #发送数据包
    def send_data_packet(self, seq):
        data = seq.to_bytes(2, 'big') + b'\x00' * (DATA_SIZE - 2)
        pkt = make_packet(FLAG_DATA, seq, 0, data=data)
        self.sock.sendto(pkt, self.server_addr)
        self.send_times[seq] = time.time()
        self.total_sent += 1

        start = (seq - 1) * DATA_SIZE
        end = seq * DATA_SIZE - 1
        logger.info(f"[发送] 第{seq}个（第{start}~{end}字节）client端已经发送")

    def run(self):
        self.connect()

        while self.base <= TOTAL_PACKETS:
            if self.base < self.next_seq:
                elapsed = time.time() - self.send_times[self.base]
                remaining = self.timeout - elapsed
                if remaining <= 0:
                    self.handle_timeout()
                    continue
            else:
                remaining = self.timeout

            #发送一个新包
            if self.next_seq < self.base + WINDOW_SIZE and self.next_seq <= TOTAL_PACKETS:
                self.send_data_packet(self.next_seq)
                self.next_seq += 1
                if self.base < self.next_seq:
                    elapsed = time.time() - self.send_times[self.base]
                    remaining = self.timeout - elapsed
                    if remaining <= 0:
                        self.handle_timeout()
                        continue

            #等待接收ACK
            try:
                if remaining > 0:
                    self.sock.settimeout(remaining)
                else:
                    self.sock.settimeout(0.001)
                data, _ = self.sock.recvfrom(2048)
            except socket.timeout:
                if self.base < self.next_seq:
                    elapsed = time.time() - self.send_times[self.base]
                    if elapsed >= self.timeout:
                        self.handle_timeout()
                continue

            #处理收到的ACK
            flag, seq, ack, _, _, _ = parse_packet(data)
            if flag == FLAG_DATACK:
                if ack > self.base:  # 累积确认
                    old_base = self.base
                    self.base = ack
                    now = time.time()
                    for s in range(old_base, ack):
                        if s in self.send_times:
                            rtt_ms = (now - self.send_times[s]) * 1000
                            self.rtt_list.append(rtt_ms)
                            start_byte = (s - 1) * DATA_SIZE
                            end_byte = s * DATA_SIZE - 1
                            logger.info(
                                f"[确认] 第{s}个（第{start_byte}~{end_byte}字节）server端已经收到，RTT是{rtt_ms:.4f} ms")
                            del self.send_times[s]

                    if self.base in self.send_times:
                        self.send_times[self.base] = now
                    self.update_timeout()


        logger.info("[完成] 所有数据包已发送并确认")
        self.show_statistics()
        self.sock.close()


        for handler in logging.getLogger().handlers:
            handler.flush()

    #打印信息
    def show_statistics(self):
        # 丢包率
        lost = self.total_sent - TOTAL_PACKETS
        loss_rate = (lost / self.total_sent) * 100 if self.total_sent > 0 else 0
        ac_rate = (TOTAL_PACKETS / self.total_sent) * 100 if self.total_sent > 0 else 0
        print("")
        print("       汇总       ")
        print(f"实际发送数据包次数: {self.total_sent}")
        print(f"成功接收包数: {TOTAL_PACKETS}")
        print(f"成功率: {ac_rate:.2f}%")
        print(f"丢包率: {loss_rate:.2f}%")

        if self.rtt_list:
            rtt_series = pd.Series(self.rtt_list)
            print("RTT统计(ms):")
            print(f"  最大RTT: {rtt_series.max():.2f}")
            print(f"  最小RTT: {rtt_series.min():.2f}")
            print(f"  平均RTT: {rtt_series.mean():.2f}")
            print(f"  RTT标准差: {rtt_series.std():.2f}")
        else:
            print("无RTT数据")

if __name__ == '__main__':
    if len(sys.argv) != 3:
        print("用法: python udpclient.py <ip地址> <端口号>")
        sys.exit(1)
    server_ip = sys.argv[1]
    server_port = int(sys.argv[2])
    client = UDPClient(server_ip, server_port)
    client.run()
