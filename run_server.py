from network.server import ChatServer

if __name__ == "__main__":
    try:
        ChatServer().start()
    except KeyboardInterrupt:
        print("\n[Server] Đã dừng")