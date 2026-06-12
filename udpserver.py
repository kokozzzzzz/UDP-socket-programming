#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
UDP Server - 基于UDP模拟可靠传输 (GBN协议接收端)
用法: python udpserver.py <server_port>
"""

import socket
import struct
import time
import random
import sys
import logging

# ==================== 协议定义 ====================
FLAG_SYN = 1
FLAG_SYNACK = 2
FLAG_ACK = 3
FLAG_DATA = 4
FLAG_DATACK = 5

HEADER_FORMAT = '!B I I H H B'
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)

# StudentID验证密钥
STUDENT_ID_KEY = 0x5A3C

# 丢包率（例如30%的数据包不回复ACK）
LOSS_RATE = 0.15

# ==================== 日志配置 ====================
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s.%(msecs)03d - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S',
    handlers=[
        logging.FileHandler('server.txt', mode='w'),
        logging.StreamHandler(sys.stdout)
    ]
)
# 清空旧日志文件（只在服务端做一次）
# open('run_log.txt', 'w').close()
#
# # 行缓冲文件处理器：每写一行立刻刷新到磁盘
# file_handler = logging.StreamHandler(open('run_log.txt', 'a', buffering=1))
# file_handler.setFormatter(logging.Formatter('%(asctime)s.%(msecs)03d - %(message)s', datefmt='%Y-%m-%d %H:%M:%S'))
#
# console_handler = logging.StreamHandler(sys.stdout)
# console_handler.setFormatter(logging.Formatter('%(asctime)s.%(msecs)03d - %(message)s', datefmt='%Y-%m-%d %H:%M:%S'))
#
# logging.basicConfig(
#     level=logging.INFO,
#     handlers=[file_handler, console_handler]
# )

logger = logging.getLogger(__name__)

# ==================== 工具函数 ====================
def make_packet(flag, seq, ack, data=b'', student_id=0):
    length = len(data)
    header = struct.pack(HEADER_FORMAT, flag, seq, ack, length, student_id, 0)
    return header + data

def parse_packet(packet):
    header = packet[:HEADER_SIZE]
    flag, seq, ack, length, student_id, reserved = struct.unpack(HEADER_FORMAT, header)
    data = packet[HEADER_SIZE:HEADER_SIZE+length]
    return flag, seq, ack, length, student_id, data

def verify_student_id(value):
    """验证学号：value XOR KEY 应在 0-9999"""
    result = value ^ STUDENT_ID_KEY
    return 0 <= result <= 9999

# ==================== Server 类 ====================
class UDPServer:
    def __init__(self, port):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('0.0.0.0', port))
        self.client_addr = None
        self.expected_seq = 1

    def run(self):
        logger.info(f"Server启动，监听端口{self.sock.getsockname()[1]}")

        # 阶段1：等待SYN
        while True:
            data, addr = self.sock.recvfrom(2048)
            flag, seq, ack, _, student_id, _ = parse_packet(data)
            if flag != FLAG_SYN:
                continue

            logger.info(f"[握手] 收到 SYN, seq={seq}, student_id=0x{student_id:04X}")
            if verify_student_id(student_id):
                logger.info("[握手] StudentID 验证通过")
                self.client_addr = addr
                server_isn = random.randint(1, 10000)
                self.server_isn = server_isn
                synack_pkt = make_packet(FLAG_SYNACK, server_isn, seq + 1)
                self.sock.sendto(synack_pkt, addr)
                logger.info(f"[握手] 发送 SYNACK, seq={server_isn}, ack={seq+1}")
                break
            else:
                logger.warning(f"[握手] StudentID 验证失败，拒绝连接")
                # 继续等待合法SYN

        # 等待ACK完成握手
        while True:
            try:
                self.sock.settimeout(3.0)  # 防止死等
                data, addr = self.sock.recvfrom(2048)
                flag, seq, ack, _, _, _ = parse_packet(data)
                if flag == FLAG_ACK and addr == self.client_addr:
                    logger.info(f"[握手] 收到 ACK, seq={seq}, ack={ack}，握手完成")
                    break
                elif flag == FLAG_SYN:  # 重传SYN
                    logger.info("[握手] 收到重传SYN，重发SYNACK")
                    synack_pkt = make_packet(FLAG_SYNACK, self.server_isn, seq + 1)
                    self.sock.sendto(synack_pkt, addr)
            except socket.timeout:
                logger.warning("[握手] 等待ACK超时，但继续等待数据")
                break  # 可以直接进入数据阶段，客户端可能会重传

        self.sock.settimeout(None)  # 取消超时
        logger.info("[数据] 开始接收数据...")
        received_count = 0

        # 阶段2：接收数据
        while True:
            data, addr = self.sock.recvfrom(2048)
            if addr != self.client_addr:
                continue
            flag, seq, ack, length, _, payload = parse_packet(data)

            if flag == FLAG_DATA:
                # 随机丢包：假装没收到
                if random.random() < LOSS_RATE:
                    logger.info(f"[丢包模拟] 收到数据包 seq={seq}，但选择不响应")
                    continue

                # 检查是否是期望的包
                if seq == self.expected_seq:
                    logger.info(f"[接收] 数据包 seq={seq} 正确接收，期望seq更新为 {self.expected_seq+1}")
                    self.expected_seq += 1
                    received_count += 1
                else:
                    logger.info(f"[失序] 收到 seq={seq}，期望 seq={self.expected_seq}，丢弃")
                    # 失序包丢弃，但可以发送重复ACK

                # 发送累积确认（确认号为expected_seq）
                ack_pkt = make_packet(FLAG_DATACK, 0, self.expected_seq)
                self.sock.sendto(ack_pkt, self.client_addr)
                logger.info(f"[确认] 发送 DATACK, ack={self.expected_seq}")

                # 判断是否全部收完
                if self.expected_seq > 30:  # 与客户端TOTAL_PACKETS一致
                    logger.info("[完成] 所有30个数据包已成功接收")
                    break

            elif flag == FLAG_SYN:  # 客户端重连
                logger.info("[握手] 收到重传SYN，重新发送SYNACK")
                #server_isn = random.randint(1, 10000)
                synack_pkt = make_packet(FLAG_SYNACK, self.server_isn, seq + 1)
                self.sock.sendto(synack_pkt, addr)

        logger.info("Server关闭")
        self.sock.close()

if __name__ == '__main__':
    if len(sys.argv) != 2:
        print("用法: python udpserver.py <端口号>")
        sys.exit(1)
    port = int(sys.argv[1])
    server = UDPServer(port)
    server.run()

