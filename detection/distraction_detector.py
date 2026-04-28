#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
分心驾驶检测器
使用MediaPipe进行头部姿态估计和视线跟踪
"""

import cv2
import numpy as np
import mediapipe as mp


class DistractionDetector:
    """分心驾驶检测器"""
    
    # 人脸关键点索引
    NOSE = 1
    LEFT_EYE_INNER = 468
    RIGHT_EYE_INNER = 473
    LEFT_EYE_OUTER = 33
    RIGHT_EYE_OUTER = 263
    LEFT_MOUTH_CORNER = 61
    RIGHT_MOUTH_CORNER = 291
    CHIN = 152
    
    def __init__(self, config=None):
        """初始化分心检测器
        
        Args:
            config: 配置字典
        """
        self.config = config or {}
        
        # 检测参数
        self.head_pitch_threshold = self.config.get('head_pitch_threshold', 30)  # 俯仰角阈值
        self.head_yaw_threshold = self.config.get('head_yaw_threshold', 30)      # 偏航角阈值
        self.gaze_off_frames = self.config.get('gaze_off_frames', 30)            # 视线偏离帧数阈值
        
        # 状态跟踪
        self.gaze_off_count = 0
        self.last_gaze_direction = 'center'
        
        # 初始化MediaPipe Face Mesh
        self.mp_face_mesh = mp.solutions.face_mesh
        self.face_mesh = self.mp_face_mesh.FaceMesh(
            static_image_mode=False,
            max_num_faces=1,
            min_detection_confidence=0.5,
            min_tracking_confidence=0.5,
            refine_landmarks=True  # 启用更精确的眼部关键点
        )
    
    def _extract_landmarks(self, face_landmarks, image_shape):
        """从MediaPipe结果中提取关键点坐标
        
        Args:
            face_landmarks: MediaPipe人脸关键点
            image_shape: 图像形状 (height, width)
            
        Returns:
            tuple: (2D关键点字典, 3D关键点字典)
        """
        h, w = image_shape[:2]
        
        landmarks_2d = {}
        landmarks_3d = {}
        
        for idx, landmark in enumerate(face_landmarks.landmark):
            # 2D坐标（像素）
            x_2d = int(landmark.x * w)
            y_2d = int(landmark.y * h)
            landmarks_2d[idx] = (x_2d, y_2d)
            
            # 3D坐标（归一化）
            landmarks_3d[idx] = (landmark.x, landmark.y, landmark.z)
        
        return landmarks_2d, landmarks_3d
    
    def _estimate_head_pose(self, landmarks_2d, landmarks_3d, image_shape):
        """估计头部姿态（俯仰角、偏航角、翻滚角）
        
        使用PnP算法估计头部姿态
        
        Args:
            landmarks_2d: 2D关键点
            landmarks_3d: 3D关键点
            image_shape: 图像形状
            
        Returns:
            tuple: (pitch, yaw, roll) 角度（度）
        """
        h, w = image_shape[:2]
        
        # 相机内参矩阵（假设）
        focal_length = w
        center = (w / 2, h / 2)
        camera_matrix = np.array([
            [focal_length, 0, center[0]],
            [0, focal_length, center[1]],
            [0, 0, 1]
        ], dtype=np.float32)
        
        # 畸变系数（假设无畸变）
        dist_coeffs = np.zeros((4, 1), dtype=np.float32)
        
        # 选择用于姿态估计的关键点（面部特征点）
        model_points = np.array([
            (0.0, 0.0, 0.0),              # 鼻尖
            (0.0, -330.0, -65.0),         # 下巴
            (-225.0, 170.0, -135.0),      # 左眼左角
            (225.0, 170.0, -135.0),       # 右眼右角
            (-150.0, -150.0, -125.0),     # 左嘴角
            (150.0, -150.0, -125.0)       # 右嘴角
        ], dtype=np.float32)
        
        # 获取对应的2D图像点
        image_points = np.array([
            landmarks_2d.get(self.NOSE, (0, 0)),
            landmarks_2d.get(self.CHIN, (0, 0)),
            landmarks_2d.get(self.LEFT_EYE_OUTER, (0, 0)),
            landmarks_2d.get(self.RIGHT_EYE_OUTER, (0, 0)),
            landmarks_2d.get(self.LEFT_MOUTH_CORNER, (0, 0)),
            landmarks_2d.get(self.RIGHT_MOUTH_CORNER, (0, 0))
        ], dtype=np.float32)
        
        try:
            # 使用PnP求解旋转向量和平移向量
            success, rotation_vector, translation_vector = cv2.solvePnP(
                model_points, image_points, camera_matrix, dist_coeffs,
                flags=cv2.SOLVEPNP_ITERATIVE
            )
            
            if success:
                # 将旋转向量转换为旋转矩阵
                rotation_matrix, _ = cv2.Rodrigues(rotation_vector)
                
                # 计算欧拉角（俯仰角、偏航角、翻滚角）
                # 使用矩阵分解获取欧拉角
                sy = np.sqrt(rotation_matrix[0, 0] ** 2 + rotation_matrix[1, 0] ** 2)
                
                singular = sy < 1e-6
                
                if not singular:
                    pitch = np.arctan2(rotation_matrix[2, 1], rotation_matrix[2, 2])
                    yaw = np.arctan2(-rotation_matrix[2, 0], sy)
                    roll = np.arctan2(rotation_matrix[1, 0], rotation_matrix[0, 0])
                else:
                    pitch = np.arctan2(-rotation_matrix[1, 2], rotation_matrix[1, 1])
                    yaw = np.arctan2(-rotation_matrix[2, 0], sy)
                    roll = 0
                
                # 转换为角度
                pitch = np.degrees(pitch)
                yaw = np.degrees(yaw)
                roll = np.degrees(roll)
                
                # 调整角度符号以符合直觉
                # pitch: 向上为正，向下为负
                # yaw: 向左为正，向右为负
                # roll: 顺时针为正，逆时针为负
                
                return pitch, yaw, roll
        
        except Exception as e:
            pass
        
        # 如果估计失败，返回默认值
        return 0.0, 0.0, 0.0
    
    def _estimate_gaze_direction(self, landmarks_2d, landmarks_3d):
        """估计视线方向
        
        通过眼部关键点分析视线方向
        
        Args:
            landmarks_2d: 2D关键点
            landmarks_3d: 3D关键点
            
        Returns:
            str: 视线方向 ('center', 'left', 'right', 'up', 'down')
        """
        # 获取眼部关键点
        left_eye_inner = landmarks_2d.get(self.LEFT_EYE_INNER, (0, 0))
        right_eye_inner = landmarks_2d.get(self.RIGHT_EYE_INNER, (0, 0))
        left_eye_outer = landmarks_2d.get(self.LEFT_EYE_OUTER, (0, 0))
        right_eye_outer = landmarks_2d.get(self.RIGHT_EYE_OUTER, (0, 0))
        
        # 计算眼睛中心点
        left_eye_center = ((left_eye_inner[0] + left_eye_outer[0]) / 2,
                           (left_eye_inner[1] + left_eye_outer[1]) / 2)
        right_eye_center = ((right_eye_inner[0] + right_eye_outer[0]) / 2,
                            (right_eye_inner[1] + right_eye_outer[1]) / 2)
        
        # 计算双眼中心
        eyes_center = ((left_eye_center[0] + right_eye_center[0]) / 2,
                      (left_eye_center[1] + right_eye_center[1]) / 2)
        
        # 获取鼻尖位置
        nose = landmarks_2d.get(self.NOSE, (0, 0))
        
        # 计算相对位置
        # 水平方向：眼睛中心相对于鼻尖的位置
        horizontal_offset = eyes_center[0] - nose[0]
        # 垂直方向：眼睛中心相对于鼻尖的位置
        vertical_offset = eyes_center[1] - nose[1]
        
        # 判断方向
        direction = 'center'
        
        # 水平方向判断
        if abs(horizontal_offset) > 20:  # 阈值，可调整
            if horizontal_offset > 0:
                direction = 'right'
            else:
                direction = 'left'
        # 垂直方向判断（如果水平方向居中）
        elif abs(vertical_offset) > 15:
            if vertical_offset > 0:
                direction = 'down'
            else:
                direction = 'up'
        
        return direction
    
    def detect(self, frame):
        """检测分心驾驶
        
        Args:
            frame: 视频帧（BGR格式）
            
        Returns:
            dict: 检测结果，包含：
                - 'is_distracted': 是否检测到分心
                - 'head_pitch': 头部俯仰角（度）
                - 'head_yaw': 头部偏航角（度）
                - 'head_roll': 头部翻滚角（度）
                - 'gaze_direction': 视线方向
                - 'gaze_off_duration': 视线偏离持续帧数
                - 'reason': 分心原因
        """
        result = {
            'is_distracted': False,
            'head_pitch': 0.0,
            'head_yaw': 0.0,
            'head_roll': 0.0,
            'gaze_direction': 'center',
            'gaze_off_duration': 0,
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
                    landmarks_2d, landmarks_3d = self._extract_landmarks(
                        face_landmarks, frame.shape
                    )
                    
                    # 估计头部姿态
                    pitch, yaw, roll = self._estimate_head_pose(
                        landmarks_2d, landmarks_3d, frame.shape
                    )
                    
                    # 估计视线方向
                    gaze_direction = self._estimate_gaze_direction(
                        landmarks_2d, landmarks_3d
                    )
                    
                    # 更新视线偏离计数
                    if gaze_direction != 'center':
                        self.gaze_off_count += 1
                    else:
                        self.gaze_off_count = 0
                    
                    self.last_gaze_direction = gaze_direction
                    
                    # 填充结果
                    result.update({
                        'head_pitch': pitch,
                        'head_yaw': yaw,
                        'head_roll': roll,
                        'gaze_direction': gaze_direction,
                        'gaze_off_duration': self.gaze_off_count
                    })
                    
                    # 判断是否分心
                    distraction_reasons = []
                    
                    # 1. 头部俯仰角过大（低头或抬头太久）
                    if abs(pitch) > self.head_pitch_threshold:
                        result['is_distracted'] = True
                        if pitch > 0:
                            distraction_reasons.append(f'低头 ({pitch:.1f}°)')
                        else:
                            distraction_reasons.append(f'抬头 ({abs(pitch):.1f}°)')
                    
                    # 2. 头部偏航角过大（左右转头）
                    if abs(yaw) > self.head_yaw_threshold:
                        result['is_distracted'] = True
                        if yaw > 0:
                            distraction_reasons.append(f'向左看 ({yaw:.1f}°)')
                        else:
                            distraction_reasons.append(f'向右看 ({abs(yaw):.1f}°)')
                    
                    # 3. 视线偏离时间过长
                    if self.gaze_off_count >= self.gaze_off_frames:
                        result['is_distracted'] = True
                        distraction_reasons.append(f'视线偏离 ({gaze_direction})')
                    
                    if distraction_reasons:
                        result['reason'] = '; '.join(distraction_reasons)
                    
                    # 只处理第一张人脸
                    break
        
        except Exception as e:
            # 静默处理错误
            pass
        
        return result
    
    def draw_detection(self, frame, detection_result):
        """在帧上绘制检测结果
        
        Args:
            frame: 视频帧
            detection_result: 检测结果
            
        Returns:
            numpy.ndarray: 绘制后的帧
        """
        if not detection_result:
            return frame
        
        # 绘制头部姿态
        pitch = detection_result.get('head_pitch', 0)
        yaw = detection_result.get('head_yaw', 0)
        gaze_direction = detection_result.get('gaze_direction', 'center')
        gaze_off_count = detection_result.get('gaze_off_duration', 0)
        
        # 状态文本
        pitch_text = f"Pitch: {pitch:.1f}°"
        yaw_text = f"Yaw: {yaw:.1f}°"
        gaze_text = f"Gaze: {gaze_direction}"
        
        # 选择颜色
        is_distracted = detection_result.get('is_distracted', False)
        if is_distracted:
            color = (0, 0, 255)  # 红色
        else:
            color = (0, 255, 0)  # 绿色
        
        # 绘制文本
        cv2.putText(frame, pitch_text, (10, 150),
                   cv2.FONT_HERSHEY_SIMPLEX, 0.6, color, 2)
        cv2.putText(frame, yaw_text, (10, 175),
                   cv2.FONT_HERSHEY_SIMPLEX, 0.6, color, 2)
        cv2.putText(frame, gaze_text, (10, 200),
                   cv2.FONT_HERSHEY_SIMPLEX, 0.6, color, 2)
        
        # 绘制视线偏离计数
        if gaze_off_count > 0:
            cv2.putText(frame, f"Gaze off: {gaze_off_count} frames", (10, 225),
                       cv2.FONT_HERSHEY_SIMPLEX, 0.6, (0, 165, 255), 2)
        
        # 绘制分心警告
        if is_distracted:
            cv2.putText(frame, "分心驾驶警告!", (10, 250),
                       cv2.FONT_HERSHEY_SIMPLEX, 0.8, (0, 0, 255), 2)
            reason = detection_result.get('reason', '')
            if reason:
                cv2.putText(frame, f"原因: {reason}", (10, 275),
                           cv2.FONT_HERSHEY_SIMPLEX, 0.5, (0, 0, 255), 1)
        
        return frame
    
    def release(self):
        """释放资源"""
        if hasattr(self, 'face_mesh'):
            self.face_mesh.close()
