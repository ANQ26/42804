#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
危险驾驶行为检测系统启动脚本
"""

import os
import sys
import argparse


def check_dependencies():
    """检查依赖是否安装"""
    required_modules = [
        'cv2',
        'torch',
        'mediapipe',
        'ultralytics',
        'flask',
        'yaml',
        'numpy',
        'pandas'
    ]
    
    missing_modules = []
    
    for module in required_modules:
        try:
            if module == 'cv2':
                import cv2
            elif module == 'yaml':
                import yaml
            else:
                __import__(module)
        except ImportError:
            missing_modules.append(module)
    
    if missing_modules:
        print(f"警告：以下依赖模块未安装: {', '.join(missing_modules)}")
        print("请运行: pip install -r requirements.txt")
        return False
    
    return True


def main():
    """主函数"""
    parser = argparse.ArgumentParser(
        description='危险驾驶行为检测系统',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
使用示例:
  # 实时检测模式（使用默认摄像头）
  python run.py --mode realtime
  
  # 检测视频文件
  python run.py --mode video --source video.mp4
  
  # 检测图片
  python run.py --mode image --source image.jpg
  
  # 启动后台管理服务（安全增强版，推荐）
  python run.py --server --secure
  
  # 启动后台管理服务（指定端口）
  python run.py --server --secure --port 8080
  
  # 启动旧版后台管理服务（不推荐）
  python run.py --server
        '''
    )
    
    # 通用参数
    parser.add_argument('--config', '-c', default='config.yaml',
                       help='配置文件路径 (默认: config.yaml)')
    parser.add_argument('--debug', '-d', action='store_true',
                       help='调试模式（生产环境不推荐）')
    
    # 运行模式
    parser.add_argument('--mode', '-m', default='realtime',
                       choices=['realtime', 'video', 'image', 'server'],
                       help='运行模式 (默认: realtime)')
    parser.add_argument('--source', '-s', default=None,
                       help='视频/图片源（摄像头索引、文件路径）')
    
    # 服务器模式参数
    parser.add_argument('--server', action='store_true',
                       help='启动后台管理服务器')
    parser.add_argument('--secure', action='store_true',
                       help='使用安全增强版服务器（推荐）')
    parser.add_argument('--port', '-p', type=int, default=None,
                       help='服务器端口')
    
    args = parser.parse_args()
    
    # 检查依赖
    check_dependencies()
    
    # 确定运行模式
    if args.server or args.mode == 'server':
        # 启动后台管理服务器
        if args.secure:
            print("=" * 60)
            print("启动安全增强版后台管理服务器...")
            print("=" * 60)
            print("安全特性:")
            print("  - JWT 令牌认证（访问令牌 + 刷新令牌）")
            print("  - bcrypt 密码哈希存储")
            print("  - 请求频率限制（防暴力破解）")
            print("  - 输入参数校验")
            print("  - 路径安全检查（防目录遍历）")
            print("  - 统一 UTC 时间")
            print("  - 详细操作日志记录")
            print("=" * 60)
            
            from admin_server_secure import SecureAdminServer
            
            server = SecureAdminServer(args.config)
            
            if args.port:
                server.port = args.port
            
            print(f"服务器地址: http://{server.host}:{server.port}")
            print(f"默认管理员账号: admin / Admin@123456")
            print("注意：首次登录后请立即修改密码！")
            print("按 Ctrl+C 停止服务器")
            print("=" * 60)
            
            server.run(debug=args.debug)
        else:
            print("警告：使用旧版服务器，建议添加 --secure 参数使用安全增强版")
            print("启动后台管理服务器...")
            from admin_server import AdminServer
            
            server = AdminServer(args.config)
            
            if args.port:
                server.port = args.port
            
            print(f"服务器地址: http://{server.host}:{server.port}")
            print(f"默认管理员账号: admin / admin123")
            print("按 Ctrl+C 停止服务器")
            
            server.run(debug=args.debug)
        
    else:
        # 启动检测系统
        print("启动危险驾驶行为检测系统...")
        from main import DriverMonitoringSystem
        
        system = DriverMonitoringSystem(args.config)
        
        print(f"运行模式: {args.mode}")
        if args.source:
            print(f"数据源: {args.source}")
        
        print("按 'q' 键退出，按 'p' 键暂停/继续")
        
        try:
            system.start(args.source, args.mode)
        except Exception as e:
            print(f"系统运行出错: {str(e)}")
            sys.exit(1)


if __name__ == '__main__':
    main()
