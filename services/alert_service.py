#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
视频处理服务
处理实时视频流、离线视频和图片
"""

import cv2
import numpy as np
from datetime import datetime
import os


class VideoService:
    """视频处理服务类"""
    
    def __init__(self, config=None):
        """初始化视频服务
        
        Args:
            config: 配置字典
        """
        self.config = config or {}
        
        # 视频参数
        self.width = self.config.get('width', 640)
        self.height = self.config.get('height', 480)
        self.fps = self.config.get('fps', 30)
        
        # 视频捕获对象
        self.cap = None
        self.is_streaming = False
        
        # 视频写入对象（用于录制）
        self.writer = None
        self.is_recording = False
        
        # 当前帧
        self.current_frame = None
        self.frame_count = 0
        
    def open_camera(self, camera_index=0):
        """打开摄像头
        
        Args:
            camera_index: 摄像头索引
            
        Returns:
            bool: 是否成功打开
        """
        try:
            self.cap = cv2.VideoCapture(camera_index)
            
            # 设置视频参数
            self.cap.set(cv2.CAP_PROP_FRAME_WIDTH, self.width)
            self.cap.set(cv2.CAP_PROP_FRAME_HEIGHT, self.height)
            self.cap.set(cv2.CAP_PROP_FPS, self.fps)
            
            # 检查是否成功打开
            if not self.cap.isOpened():
                raise Exception(f"无法打开摄像头: {camera_index}")
            
            self.is_streaming = True
            self.frame_count = 0
            
            return True
            
        except Exception as e:
            print(f"打开摄像头失败: {str(e)}")
            return False
    
    def open_video_file(self, video_path):
        """打开视频文件
        
        Args:
            video_path: 视频文件路径
            
        Returns:
            bool: 是否成功打开
        """
        try:
            if not os.path.exists(video_path):
                raise FileNotFoundError(f"视频文件不存在: {video_path}")
            
            self.cap = cv2.VideoCapture(video_path)
            
            if not self.cap.isOpened():
                raise Exception(f"无法打开视频文件: {video_path}")
            
            # 获取视频参数
            self.width = int(self.cap.get(cv2.CAP_PROP_FRAME_WIDTH))
            self.height = int(self.cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
            self.fps = int(self.cap.get(cv2.CAP_PROP_FPS))
            
            self.is_streaming = True
            self.frame_count = 0
            
            return True
            
        except Exception as e:
            print(f"打开视频文件失败: {str(e)}")
            return False
    
    def read_frame(self):
        """读取下一帧
        
        Returns:
            tuple: (ret, frame) 是否成功和帧数据
        """
        if not self.cap or not self.cap.isOpened():
            return False, None
        
        ret, frame = self.cap.read()
        
        if ret:
            self.current_frame = frame.copy()
            self.frame_count += 1
            
            # 调整帧大小（如果需要）
            if frame.shape[1] != self.width or frame.shape[0] != self.height:
                frame = cv2.resize(frame, (self.width, self.height))
        
        return ret, frame
    
    def get_current_frame(self):
        """获取当前帧
        
        Returns:
            numpy.ndarray: 当前帧的副本
        """
        if self.current_frame is not None:
            return self.current_frame.copy()
        return None
    
    def start_recording(self, output_path, codec='XVID'):
        """开始录制视频
        
        Args:
            output_path: 输出文件路径
            codec: 视频编码格式
            
        Returns:
            bool: 是否成功开始
        """
        try:
            # 确保输出目录存在
            output_dir = os.path.dirname(output_path)
            if output_dir and not os.path.exists(output_dir):
                os.makedirs(output_dir)
            
            # 创建视频写入对象
            fourcc = cv2.VideoWriter_fourcc(*codec)
            self.writer = cv2.VideoWriter(
                output_path,
                fourcc,
                self.fps,
                (self.width, self.height)
            )
            
            if not self.writer.isOpened():
                raise Exception(f"无法创建视频文件: {output_path}")
            
            self.is_recording = True
            return True
            
        except Exception as e:
            print(f"开始录制失败: {str(e)}")
            return False
    
    def stop_recording(self):
        """停止录制"""
        if self.writer:
            self.writer.release()
            self.writer = None
        
        self.is_recording = False
    
    def write_frame(self, frame):
        """写入帧到录制文件
        
        Args:
            frame: 要写入的帧
        """
        if self.is_recording and self.writer:
            # 确保帧大小正确
            if frame.shape[1] != self.width or frame.shape[0] != self.height:
                frame = cv2.resize(frame, (self.width, self.height))
            
            self.writer.write(frame)
    
    def save_frame(self, frame, output_path):
        """保存单帧为图片
        
        Args:
            frame: 要保存的帧
            output_path: 输出文件路径
            
        Returns:
            bool: 是否成功保存
        """
        try:
            # 确保输出目录存在
            output_dir = os.path.dirname(output_path)
            if output_dir and not os.path.exists(output_dir):
                os.makedirs(output_dir)
            
            # 保存图片
            cv2.imwrite(output_path, frame)
            return True
            
        except Exception as e:
            print(f"保存帧失败: {str(e)}")
            return False
    
    def read_image(self, image_path):
        """读取图片文件
        
        Args:
            image_path: 图片文件路径
            
        Returns:
            numpy.ndarray: 图片数据，失败返回None
        """
        try:
            if not os.path.exists(image_path):
                raise FileNotFoundError(f"图片文件不存在: {image_path}")
            
            frame = cv2.imread(image_path)
            
            if frame is None:
                raise Exception(f"无法读取图片: {image_path}")
            
            # 调整大小
            if frame.shape[1] != self.width or frame.shape[0] != self.height:
                frame = cv2.resize(frame, (self.width, self.height))
            
            return frame
            
        except Exception as e:
            print(f"读取图片失败: {str(e)}")
            return None
    
    def draw_text(self, frame, text, position, font_scale=1, color=(255, 255, 255), thickness=2):
        """在帧上绘制文字
        
        Args:
            frame: 视频帧
            text: 文字内容
            position: 位置 (x, y)
            font_scale: 字体大小
            color: 颜色 (B, G, R)
            thickness: 线条粗细
            
        Returns:
            numpy.ndarray: 绘制后的帧
        """
        cv2.putText(
            frame,
            text,
            position,
            cv2.FONT_HERSHEY_SIMPLEX,
            font_scale,
            color,
            thickness
        )
        return frame
    
    def draw_rectangle(self, frame, bbox, color=(0, 255, 0), thickness=2):
        """在帧上绘制矩形框
        
        Args:
            frame: 视频帧
            bbox: 边界框 [x1, y1, x2, y2]
            color: 颜色 (B, G, R)
            thickness: 线条粗细
            
        Returns:
            numpy.ndarray: 绘制后的帧
        """
        x1, y1, x2, y2 = map(int, bbox)
        cv2.rectangle(frame, (x1, y1), (x2, y2), color, thickness)
        return frame
    
    def draw_alert_overlay(self, frame, alert_type, message, level='medium'):
        """在帧上绘制预警叠加层
        
        Args:
            frame: 视频帧
            alert_type: 预警类型
            message: 预警消息
            level: 预警等级 ('low', 'medium', 'high')
            
        Returns:
            numpy.ndarray: 绘制后的帧
        """
        # 根据预警等级选择颜色
        if level == 'high':
            color = (0, 0, 255)  # 红色
            alpha = 0.3
        elif level == 'medium':
            color = (0, 255, 255)  # 黄色
            alpha = 0.2
        else:
            color = (0, 255, 0)  # 绿色
            alpha = 0.1
        
        # 创建半透明叠加层
        overlay = frame.copy()
        
        # 绘制预警区域（屏幕顶部的警告条）
        cv2.rectangle(overlay, (0, 0), (frame.shape[1], 60), color, -1)
        
        # 应用透明度
        cv2.addWeighted(overlay, alpha, frame, 1 - alpha, 0, frame)
        
        # 绘制文字
        text = f"[{alert_type}] {message}"
        text_size = cv2.getTextSize(text, cv2.FONT_HERSHEY_SIMPLEX, 0.8, 2)[0]
        
        # 居中文字
        text_x = (frame.shape[1] - text_size[0]) // 2
        text_y = 40
        
        cv2.putText(
            frame,
            text,
            (text_x, text_y),
            cv2.FONT_HERSHEY_SIMPLEX,
            0.8,
            color,
            2
        )
        
        return frame
    
    def add_timestamp(self, frame):
        """在帧上添加时间戳
        
        Args:
            frame: 视频帧
            
        Returns:
            numpy.ndarray: 添加时间戳后的帧
        """
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        # 绘制时间戳背景
        text_size = cv2.getTextSize(timestamp, cv2.FONT_HERSHEY_SIMPLEX, 0.6, 2)[0]
        text_x = frame.shape[1] - text_size[0] - 10
        text_y = 30
        
        # 绘制半透明背景
        overlay = frame.copy()
        cv2.rectangle(
            overlay,
            (text_x - 5, text_y - text_size[1] - 5),
            (text_x + text_size[0] + 5, text_y + 5),
            (0, 0, 0),
            -1
        )
        cv2.addWeighted(overlay, 0.5, frame, 0.5, 0, frame)
        
        # 绘制时间戳文字
        cv2.putText(
            frame,
            timestamp,
            (text_x, text_y),
            cv2.FONT_HERSHEY_SIMPLEX,
            0.6,
            (255, 255, 255),
            2
        )
        
        return frame
    
    def get_video_info(self):
        """获取视频信息
        
        Returns:
            dict: 视频信息
        """
        if not self.cap:
            return {}
        
        return {
            'width': self.width,
            'height': self.height,
            'fps': self.fps,
            'frame_count': self.frame_count,
            'is_streaming': self.is_streaming,
            'is_recording': self.is_recording
        }
    
    def release(self):
        """释放资源"""
        self.stop_recording()
        
        if self.cap:
            self.cap.release()
            self.cap = None
        
        self.is_streaming = False
        self.current_frame = None
