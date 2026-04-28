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
  
  # 启动后台管理服务
  python run.py --server
  
  # 启动后台管理服务（指定端口）
  python run.py --server --port 8080
        '''
    )
    
    # 通用参数
    parser.add_argument('--config', '-c', default='config.yaml',
                       help='配置文件路径 (默认: config.yaml)')
    parser.add_argument('--debug', '-d', action='store_true',
                       help='调试模式')
    
    # 运行模式
    parser.add_argument('--mode', '-m', default='realtime',
                       choices=['realtime', 'video', 'image', 'server'],
                       help='运行模式 (默认: realtime)')
    parser.add_argument('--source', '-s', default=None,
                       help='视频/图片源（摄像头索引、文件路径）')
    
    # 服务器模式参数
    parser.add_argument('--server', action='store_true',
                       help='启动后台管理服务器')
    parser.add_argument('--port', '-p', type=int, default=None,
                       help='服务器端口')
    
    args = parser.parse_args()
    
    # 检查依赖
    check_dependencies()
    
    # 确定运行模式
    if args.server or args.mode == 'server':
        # 启动后台管理服务器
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
