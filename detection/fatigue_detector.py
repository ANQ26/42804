#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
疲劳驾驶检测器
使用MediaPipe进行人脸关键点检测，分析眼睛闭合和打哈欠情况
"""

import cv2
import numpy as np
import mediapipe as mp


class FatigueDetector:
    """疲劳驾驶检测器"""
    
    # 人脸关键点索引
    LEFT_EYE_INDICES = [33, 160, 158, 133, 153, 144]  # 左眼关键点
    RIGHT_EYE_INDICES = [362, 385, 387, 263, 373, 380]  # 右眼关键点
    MOUTH_INDICES = [13, 14, 78, 308]  # 嘴巴关键点（上下唇和嘴角）
    
    def __init__(self, config=None):
        """初始化疲劳检测器
        
        Args:
            config: 配置字典
        """
        self.config = config or {}
        
        # 检测参数
        self.eye_closed_threshold = self.config.get('eye_closed_threshold', 0.25)
        self.eye_closed_frames = self.config.get('eye_closed_frames', 15)
        self.yawn_threshold = self.config.get('yawn_threshold', 0.6)
        self.perclos_threshold = self.config.get('perclos_threshold', 0.4)
        
        # 状态跟踪
        self.eye_closed_count = 0
        self.yawn_count = 0
        self.perclos_window = []
        self.perclos_window_size = 60  # PERCLOS计算窗口（约2秒，30fps）
        
        # 初始化MediaPipe Face Mesh
        self.mp_face_mesh = mp.solutions.face_mesh
        self.face_mesh = self.mp_face_mesh.FaceMesh(
            static_image_mode=False,
            max_num_faces=1,
            min_detection_confidence=0.5,
            min_tracking_confidence=0.5
        )
        
        self.mp_drawing = mp.solutions.drawing_utils
    
    def _calculate_eye_aspect_ratio(self, landmarks, eye_indices):
        """计算眼睛纵横比（EAR）
        
        EAR = (|p2 - p6| + |p3 - p5|) / (2 * |p1 - p4|)
        
        Args:
            landmarks: 人脸关键点
            eye_indices: 眼睛关键点索引
            
        Returns:
            float: 眼睛纵横比
        """
        # 获取眼睛关键点
        eye_points = [landmarks[i] for i in eye_indices]
        
        # 计算垂直距离
        v1 = np.linalg.norm(np.array(eye_points[1]) - np.array(eye_points[5]))
        v2 = np.linalg.norm(np.array(eye_points[2]) - np.array(eye_points[4]))
        
        # 计算水平距离
        h = np.linalg.norm(np.array(eye_points[0]) - np.array(eye_points[3]))
        
        # 计算EAR
        ear = (v1 + v2) / (2.0 * h)
        
        return ear
    
    def _calculate_mouth_aspect_ratio(self, landmarks):
        """计算嘴巴纵横比（MAR），用于检测打哈欠
        
        Args:
            landmarks: 人脸关键点
            
        Returns:
            float: 嘴巴纵横比
        """
        # 上唇和下唇中点
        upper_lip = landmarks[13]
        lower_lip = landmarks[14]
        
        # 左右嘴角
        left_corner = landmarks[78]
        right_corner = landmarks[308]
        
        # 计算嘴巴高度和宽度
        mouth_height = np.linalg.norm(np.array(upper_lip) - np.array(lower_lip))
        mouth_width = np.linalg.norm(np.array(left_corner) - np.array(right_corner))
        
        # 计算MAR
        mar = mouth_height / mouth_width
        
        return mar
    
    def _extract_landmarks(self, face_landmarks, image_shape):
        """从MediaPipe结果中提取关键点坐标
        
        Args:
            face_landmarks: MediaPipe人脸关键点
            image_shape: 图像形状 (height, width)
            
        Returns:
            list: 关键点坐标列表 [(x, y), ...]
        """
        h, w = image_shape[:2]
        landmarks = []
        
        for landmark in face_landmarks.landmark:
            x = int(landmark.x * w)
            y = int(landmark.y * h)
            landmarks.append((x, y))
        
        return landmarks
    
    def _calculate_perclos(self):
        """计算PERCLOS（Percentage of Eyelid Closure）
        
        PERCLOS = 闭眼帧数 / 总帧数 * 100%
        
        Returns:
            float: PERCLOS值
        """
        if not self.perclos_window:
            return 0.0
        
        closed_count = sum(1 for is_closed in self.perclos_window if is_closed)
        perclos = closed_count / len(self.perclos_window)
        
        return perclos
    
    def detect(self, frame):
        """检测疲劳驾驶
        
        Args:
            frame: 视频帧（BGR格式）
            
        Returns:
            dict: 检测结果，包含：
                - 'is_fatigued': 是否检测到疲劳
                - 'left_ear': 左眼纵横比
                - 'right_ear': 右眼纵横比
                - 'avg_ear': 平均EAR
                - 'mar': 嘴巴纵横比
                - 'perclos': PERCLOS值
                - 'eye_closed': 眼睛是否闭合
                - 'yawning': 是否在打哈欠
                - 'reason': 疲劳原因
        """
        result = {
            'is_fatigued': False,
            'left_ear': 0.0,
            'right_ear': 0.0,
            'avg_ear': 0.0,
            'mar': 0.0,
            'perclos': 0.0,
            'eye_closed': False,
            'yawning': False,
            'reason': None
        }
        
        try:
            # 转换为RGB
            rgb_frame = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
            rgb_frame.flags.writeable = False
            
            # 检测人脸关键点
            results = self.face_mesh.process(rgb_frame)
            
            rgb_frame.flags.writeable = True
            
            if results.multi_face_landmarks:
                for face_landmarks in results.multi_face_landmarks:
                    # 提取关键点
                    landmarks = self._extract_landmarks(face_landmarks, frame.shape)
                    
                    # 计算眼睛纵横比
                    left_ear = self._calculate_eye_aspect_ratio(landmarks, self.LEFT_EYE_INDICES)
                    right_ear = self._calculate_eye_aspect_ratio(landmarks, self.RIGHT_EYE_INDICES)
                    avg_ear = (left_ear + right_ear) / 2
                    
                    # 计算嘴巴纵横比
                    mar = self._calculate_mouth_aspect_ratio(landmarks)
                    
                    # 检测眼睛闭合
                    eye_closed = avg_ear < self.eye_closed_threshold
                    
                    # 更新PERCLOS窗口
                    self.perclos_window.append(eye_closed)
                    if len(self.perclos_window) > self.perclos_window_size:
                        self.perclos_window.pop(0)
                    
                    # 计算PERCLOS
                    perclos = self._calculate_perclos()
                    
                    # 更新眼睛闭合计数
                    if eye_closed:
                        self.eye_closed_count += 1
                    else:
                        self.eye_closed_count = 0
                    
                    # 检测打哈欠
                    yawning = mar > self.yawn_threshold
                    if yawning:
                        self.yawn_count += 1
                    else:
                        self.yawn_count = 0
                    
                    # 填充结果
                    result.update({
                        'left_ear': left_ear,
                        'right_ear': right_ear,
                        'avg_ear': avg_ear,
                        'mar': mar,
                        'perclos': perclos,
                        'eye_closed': eye_closed,
                        'yawning': yawning
                    })
                    
                    # 判断是否疲劳
                    fatigue_reasons = []
                    
                    # 1. 长时间闭眼
                    if self.eye_closed_count >= self.eye_closed_frames:
                        result['is_fatigued'] = True
                        fatigue_reasons.append('长时间闭眼')
                    
                    # 2. PERCLOS过高
                    if perclos >= self.perclos_threshold:
                        result['is_fatigued'] = True
                        fatigue_reasons.append(f'PERCLOS过高 ({perclos:.2%})')
                    
                    # 3. 频繁打哈欠
                    if self.yawn_count >= 5:  # 连续5帧检测到打哈欠
                        result['is_fatigued'] = True
                        fatigue_reasons.append('频繁打哈欠')
                    
                    if fatigue_reasons:
                        result['reason'] = '; '.join(fatigue_reasons)
                    
                    # 只处理第一张人脸
                    break
        
        except Exception as e:
            # 静默处理错误，避免影响主流程
            pass
        
        return result
    
    def draw_landmarks(self, frame, detection_result):
        """在帧上绘制检测结果
        
        Args:
            frame: 视频帧
            detection_result: 检测结果
            
        Returns:
            numpy.ndarray: 绘制后的帧
        """
        if not detection_result:
            return frame
        
        # 绘制EAR值
        avg_ear = detection_result.get('avg_ear', 0)
        perclos = detection_result.get('perclos', 0)
        mar = detection_result.get('mar', 0)
        
        # 状态文本
        ear_text = f"EAR: {avg_ear:.2f}"
        perclos_text = f"PERCLOS: {perclos:.2%}"
        mar_text = f"MAR: {mar:.2f}"
        
        # 选择颜色
        if detection_result.get('eye_closed', False):
            ear_color = (0, 0, 255)  # 红色
        else:
            ear_color = (0, 255, 0)  # 绿色
        
        if detection_result.get('yawning', False):
            mar_color = (0, 0, 255)  # 红色
        else:
            mar_color = (0, 255, 0)  # 绿色
        
        # 绘制文本
        cv2.putText(frame, ear_text, (10, 60),
                   cv2.FONT_HERSHEY_SIMPLEX, 0.6, ear_color, 2)
        cv2.putText(frame, perclos_text, (10, 85),
                   cv2.FONT_HERSHEY_SIMPLEX, 0.6, (255, 255, 255), 2)
        cv2.putText(frame, mar_text, (10, 110),
                   cv2.FONT_HERSHEY_SIMPLEX, 0.6, mar_color, 2)
        
        # 绘制疲劳状态
        if detection_result.get('is_fatigued', False):
            cv2.putText(frame, "疲劳驾驶警告!", (10, 140),
                       cv2.FONT_HERSHEY_SIMPLEX, 0.8, (0, 0, 255), 2)
        
        return frame
    
    def release(self):
        """释放资源"""
        if hasattr(self, 'face_mesh'):
            self.face_mesh.close()
