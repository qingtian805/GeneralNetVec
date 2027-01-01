import numpy as np

class Model:
    """
    ## 模型管理基类

    在整个项目中，有两个地方需要使用到网络流量评估模型：
    - 评估一条流量表示 Unit
    - 评估一条流量

    整体的流程表示如下：
    ```
    Unit --+
           |
    Pcap --+--> scapy.PacketList --> Extractor --> Model --> RMSE --> Result(Exam)
                                         |
                             mimic_set --+--> calculate distance --> Result(Eval)
    ```
    发现，两种流程都需要维护一个模型，只是使用的部分有所不同。
    因此，设计一个模型管理类管理模型，包含其提取器与模型的全生命周期，将这部分需求抽象出来：

    管理一个评估器/测评器模型的全生命周期:
    * 训练模型：训练提取器（如果需要）与模型
    * 保存模型：将训练的模型存放到文件中
    * 加载模型：从文件中读取模型
    * 获取提取器与模型：返回一个指向提取器与模型的指针，不负责具体操作
    """
    def load_model(self, model_save_path: str):
        """
        负责实现从指定路径加载模型的操作
        """
        pass

    def save_model(self, model_save_path: str):
        """
        负责向指定路径保存模型, 暴露此 API 考虑另存为需求
        """
        pass

    def train_model(self, model_save_path: str, train_pcap: str, *args, **kwargs):
        """
        使用 train_pcap 训练模型，并将模型存入 model_save_path。
        在实现时后跟对应模型的超参数设置

        :param model_save_path: 模型保存路径
        :param train_pcap: 训练模型的 pcap 数据集
        """
        pass

    def get_extractor(self):
        """
        获取提取器实例

        :return: 返回一个提取器指针，类型根据具体模型不同
        """
        pass

    def get_model(self):
        """
        获取模型实例

        :return: 返回一个模型指针，类型根据具体模型不同
        """
        pass
