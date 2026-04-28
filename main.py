#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
危险驾驶行为检测系统主程序
"""

import argparse
import logging
import os
import sys
import threading
from datetime import datetime

import cv2
import yaml

from detection.fatigue_detector import FatigueDetector
from detection.distraction_detector import DistractionDetector
from detection.object_detector import ObjectDetector
from services.alert_service import AlertService
from services.video_service import VideoService
from services.storage_service import StorageService
from utils.config import load_config
from utils.logger import setup_logger


class DriverMonitoringSystem:
    """危险驾驶行为检测系统主类"""
    
    def __init__(self, config_path='config.yaml'):
        """初始化系统"""
        # 加载配置
        self.config = load_config(config_path)
        
        # 设置日志
        self.logger = setup_logger('main', self.config.get('logging', {}))
        
        # 初始化各模块
        self._init_modules()
        
        # 系统状态
        self.is_running = False
        self.is_paused = False
        
        self.logger.info("危险驾驶行为检测系统初始化完成")
    
    def _init_modules(self):
        """初始化各功能模块"""
        try:
            # 初始化检测模块
            self.fatigue_detector = FatigueDetector(self.config.get('detection', {}).get('fatigue', {}))
            self.distraction_detector = DistractionDetector(self.config.get('detection', {}).get('distraction', {}))
            self.object_detector = ObjectDetector(self.config.get('detection', {}))
            
            # 初始化服务模块
            self.alert_service = AlertService(self.config.get('alert', {}))
            self.video_service = VideoService(self.config.get('video_source', {}))
            self.storage_service = StorageService(self.config.get('storage', {}))
            
            self.logger.info("所有模块初始化成功")
            
        except Exception as e:
            self.logger.error(f"模块初始化失败: {str(e)}")
            raise
    
    def start(self, source=None, mode='realtime'):
        """启动系统
        
        Args:
            source: 视频源（摄像头索引、视频文件路径或图片路径）
            mode: 运行模式（realtime: 实时视频, video: 离线视频, image: 图片检测）
        """
        self.is_running = True
        self.is_paused = False
        
        self.logger.info(f"系统启动，运行模式: {mode}")
        
        try:
            if mode == 'image':
                self._process_image(source)
            else:
                self._process_video(source, mode)
                
        except KeyboardInterrupt:
            self.logger.info("收到键盘中断信号，正在停止...")
        except Exception as e:
            self.logger.error(f"运行时错误: {str(e)}")
        finally:
            self.stop()
    
    def _process_image(self, image_path):
        """处理单张图片
        
        Args:
            image_path: 图片路径
        """
        if not image_path or not os.path.exists(image_path):
            self.logger.error("未指定有效的图片路径")
            return
        
        self.logger.info(f"处理图片: {image_path}")
        
        # 读取图片
        frame = cv2.imread(image_path)
        if frame is None:
            self.logger.error(f"无法读取图片: {image_path}")
            return
        
        # 检测
        detections = self._detect(frame)
        
        # 绘制检测结果
        frame = self._draw_detections(frame, detections)
        
        # 保存结果
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        output_path = os.path.join(
            self.config.get('storage', {}).get('files', {}).get('screenshots', 'data/alerts/screenshots'),
            f"detection_{timestamp}.jpg"
        )
        cv2.imwrite(output_path, frame)
        self.logger.info(f"检测结果已保存: {output_path}")
        
        # 显示结果
        cv2.imshow('检测结果', frame)
        cv2.waitKey(0)
        cv2.destroyAllWindows()
    
    def _process_video(self, source, mode):
        """处理视频流
        
        Args:
            source: 视频源
            mode: 运行模式
        """
        # 初始化视频捕获
        if mode == 'realtime':
            source = source or self.config.get('video_source', {}).get('camera_index', 0)
        
        cap = cv2.VideoCapture(source)
        if not cap.isOpened():
            self.logger.error(f"无法打开视频源: {source}")
            return
        
        self.logger.info(f"视频流已打开: {source}")
        
        # 帧率控制
        fps = self.config.get('video_source', {}).get('fps', 30)
        frame_delay = int(1000 / fps)
        
        # 处理循环
        while self.is_running:
            if self.is_paused:
                cv2.waitKey(100)
                continue
            
            # 读取帧
            ret, frame = cap.read()
            if not ret:
                if mode == 'realtime':
                    self.logger.warning("无法读取帧，尝试重新连接...")
                    continue
                else:
                    self.logger.info("视频处理完成")
                    break
            
            # 检测
            detections = self._detect(frame)
            
            # 处理检测结果
            self._handle_detections(detections, frame)
            
            # 绘制检测结果
            frame = self._draw_detections(frame, detections)
            
            # 显示
            cv2.imshow('危险驾驶行为检测系统', frame)
            
            # 键盘控制
            key = cv2.waitKey(frame_delay) & 0xFF
            if key == ord('q'):
                self.logger.info("用户请求退出")
                break
            elif key == ord('p'):
                self.is_paused = not self.is_paused
                status = "暂停" if self.is_paused else "继续"
                self.logger.info(f"系统{status}")
        
        # 释放资源
        cap.release()
        cv2.destroyAllWindows()
    
    def _detect(self, frame):
        """执行所有检测
        
        Args:
            frame: 视频帧
            
        Returns:
            dict: 检测结果
        """
        detections = {
            'timestamp': datetime.now(),
            'fatigue': None,
            'distraction': None,
            'objects': [],
            'alerts': []
        }
        
        try:
            # 疲劳检测
            fatigue_result = self.fatigue_detector.detect(frame)
            if fatigue_result:
                detections['fatigue'] = fatigue_result
                if fatigue_result.get('is_fatigued', False):
                    detections['alerts'].append({
                        'type': 'fatigue',
                        'level': 'high',
                        'message': self.config.get('alert', {}).get('messages', {}).get('fatigue', '检测到疲劳驾驶'),
                        'details': fatigue_result
                    })
            
            # 分心检测
            distraction_result = self.distraction_detector.detect(frame)
            if distraction_result:
                detections['distraction'] = distraction_result
                if distraction_result.get('is_distracted', False):
                    detections['alerts'].append({
                        'type': 'distraction',
                        'level': 'medium',
                        'message': self.config.get('alert', {}).get('messages', {}).get('distraction', '检测到分心驾驶'),
                        'details': distraction_result
                    })
            
            # 目标检测（接打电话、抽烟、安全带）
            objects_result = self.object_detector.detect(frame)
            if objects_result:
                detections['objects'] = objects_result
                
                # 检查是否有危险行为
                for obj in objects_result:
                    obj_type = obj.get('class', '').lower()
                    
                    if obj_type == 'cell phone':
                        detections['alerts'].append({
                            'type': 'phone',
                            'level': 'high',
                            'message': self.config.get('alert', {}).get('messages', {}).get('phone', '检测到接打电话'),
                            'details': obj
                        })
                    elif obj_type == 'cigarette':
                        detections['alerts'].append({
                            'type': 'smoking',
                            'level': 'medium',
                            'message': self.config.get('alert', {}).get('messages', {}).get('smoking', '检测到抽烟行为'),
                            'details': obj
                        })
            
        except Exception as e:
            self.logger.error(f"检测过程中出错: {str(e)}")
        
        return detections
    
    def _handle_detections(self, detections, frame):
        """处理检测结果，触发预警和存储
        
        Args:
            detections: 检测结果
            frame: 视频帧
        """
        alerts = detections.get('alerts', [])
        
        for alert in alerts:
            # 触发预警
            self.alert_service.trigger(alert)
            
            # 存储告警记录
            self.storage_service.save_alert(alert, frame)
    
    def _draw_detections(self, frame, detections):
        """在帧上绘制检测结果
        
        Args:
            frame: 视频帧
            detections: 检测结果
            
        Returns:
            numpy.ndarray: 绘制后的帧
        """
        # 绘制目标检测框
        for obj in detections.get('objects', []):
            x1, y1, x2, y2 = obj.get('bbox', [0, 0, 0, 0])
            label = obj.get('class', '')
            confidence = obj.get('confidence', 0)
            
            # 选择颜色
            if label.lower() == 'cell phone':
                color = (0, 0, 255)  # 红色
            elif label.lower() == 'cigarette':
                color = (0, 165, 255)  # 橙色
            else:
                color = (0, 255, 0)  # 绿色
            
            # 绘制框和标签
            cv2.rectangle(frame, (int(x1), int(y1)), (int(x2), int(y2)), color, 2)
            text = f"{label} {confidence:.2f}"
            cv2.putText(frame, text, (int(x1), int(y1) - 10),
                       cv2.FONT_HERSHEY_SIMPLEX, 0.6, color, 2)
        
        # 绘制预警信息
        alerts = detections.get('alerts', [])
        if alerts:
            # 绘制预警标题
            cv2.putText(frame, "警告", (10, 30),
                       cv2.FONT_HERSHEY_SIMPLEX, 1, (0, 0, 255), 2)
            
            # 绘制每个预警
            y_offset = 60
            for alert in alerts:
                alert_type = alert.get('type', '')
                message = alert.get('message', '')
                level = alert.get('level', 'low')
                
                # 根据预警等级选择颜色
                if level == 'high':
                    color = (0, 0, 255)  # 红色
                elif level == 'medium':
                    color = (0, 255, 255)  # 黄色
                else:
                    color = (0, 255, 0)  # 绿色
                
                # 绘制预警消息
                cv2.putText(frame, message, (10, y_offset),
                           cv2.FONT_HERSHEY_SIMPLEX, 0.7, color, 2)
                y_offset += 30
        
        # 绘制系统状态
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        cv2.putText(frame, timestamp, (frame.shape[1] - 200, 30),
                   cv2.FONT_HERSHEY_SIMPLEX, 0.5, (255, 255, 255), 1)
        
        return frame
    
    def pause(self):
        """暂停系统"""
        self.is_paused = True
        self.logger.info("系统已暂停")
    
    def resume(self):
        """恢复系统"""
        self.is_paused = False
        self.logger.info("系统已恢复")
    
    def stop(self):
        """停止系统"""
        self.is_running = False
        self.is_paused = False
        
        # 释放资源
        if hasattr(self, 'video_service'):
            self.video_service.release()
        
        self.logger.info("系统已停止")


def main():
    """主函数"""
    parser = argparse.ArgumentParser(description='危险驾驶行为检测系统')
    parser.add_argument('--config', '-c', default='config.yaml',
                       help='配置文件路径 (默认: config.yaml)')
    parser.add_argument('--source', '-s', default=None,
                       help='视频源（摄像头索引、视频文件路径或图片路径）')
    parser.add_argument('--mode', '-m', default='realtime',
                       choices=['realtime', 'video', 'image'],
                       help='运行模式 (默认: realtime)')
    parser.add_argument('--debug', '-d', action='store_true',
                       help='调试模式')
    
    args = parser.parse_args()
    
    try:
        # 创建系统实例
        system = DriverMonitoringSystem(args.config)
        
        # 启动系统
        system.start(args.source, args.mode)
        
    except Exception as e:
        logging.error(f"系统启动失败: {str(e)}")
        sys.exit(1)


if __name__ == '__main__':
    main()
