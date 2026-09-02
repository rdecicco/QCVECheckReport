/*!
   QCVECheckReport project

   @file: qsqltableview.cpp

   @author: Raffaele de Cicco <decicco.raffaele@gmail.com>

   @abstract:
   This tool is able to create a report to analyze CVE of a yocto build image using CVECheck json report and
   NVD CVE DB of NIST created by the same tool retriving information by https://www.nist.gov/

   @copyright: Copyright 2024 Raffaele de Cicco <decicco.raffaele@gmail.com>

   @legalese:
   Licensed under the General Public License, Version 3.0 (the "License");
   you may not use this file except in compliance with the License.
   See file gnu-gpl-v3.0.md or obtain a copy of the License at

       https://www.gnu.org/licenses/gpl-3.0.html

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
 */

#include "qsqltableview.h"
#include "qsqlquerymodel.h"
#include "optionsmanager.h"
#include "reportdata.h"
#include <qcoreevent.h>
#include <QSqlTableModel>
#include <QEvent>
#include <QHelpEvent>
#include <QToolTip>

QSqlTableView::QSqlTableView(QSqlQueryModel *sqlQueryModel, QWidget* parent): QTableView(parent), sqlModel(sqlQueryModel), model(new QStandardItemModel(this))
{
    updateStandardItemModel(sqlModel->index(0, 0), sqlModel->index(sqlModel->rowCount()-1, sqlModel->columnCount()-1));
}

QSqlTableView::~QSqlTableView() = default;

QStandardItemModel *QSqlTableView::getModel()
{
    return model;
}

void QSqlTableView::setSqlQueryModel(QSqlQueryModel *sqlQueryModel)
{
    delete sqlModel;
    sqlModel = sqlQueryModel;
    updateStandardItemModel(sqlModel->index(0, 0), sqlModel->index(sqlModel->rowCount()-1, sqlModel->columnCount()-1));
}

QSqlQueryModel *QSqlTableView::getSqlQueryModel()
{
    return sqlModel;
}

void QSqlTableView::updateStandardItemModel(const QModelIndex &topLeft, const QModelIndex &bottomRight, const QList<int> &roles)
{
    delete model;
    model = new QStandardItemModel(bottomRight.row()- topLeft.row(), bottomRight.column() - topLeft.column());
    for (int i=0; i< sqlModel->columnCount(); ++i)
    {
        model->setHorizontalHeaderItem(i, new QStandardItem(sqlModel->headerData(i, Qt::Horizontal).toString()));
    }

    for (int i=0; i< sqlModel->columnCount(); ++i)
    {
        for (int j=0; j< sqlModel->rowCount(); ++j)
        {
            QStandardItem *item = new QStandardItem(j, i);
            item->setText(sqlModel->index(j,i).data().toString());
            item->setTextAlignment(Qt::AlignCenter);
            model->setItem(j, i, item);
        }
    }
    setModel(model);
}

bool QSqlTableView::viewportEvent(QEvent *event) {
    if (event->type() == QEvent::ToolTip) {
        QHelpEvent *helpEvent = static_cast<QHelpEvent*>(event);
        QModelIndex index = indexAt(helpEvent->pos());

        if (index.isValid()) {
            QString text = index.data(Qt::DisplayRole).toString();
            if (text.length() < 50) {
                QToolTip::showText(helpEvent->globalPos(), text, this);
            } else {
                QToolTip::showText(helpEvent->globalPos(), "<p style='text-align: justify;'>" + text + "</p>", this);
            }
        } else {
            QToolTip::hideText();
            event->ignore();
        }
        return true;
    }
    return QTableView::viewportEvent(event);
}

QPackagesTableView::QPackagesTableView(QSqlQueryModel *sqlQueryModel, QWidget* parent):
    QSqlTableView(sqlQueryModel, parent)
{
}

QPackagesTableView::~QPackagesTableView() = default;

bool QPackagesTableView::viewportEvent(QEvent *event) {
    if (event->type() == QEvent::ToolTip) {
        QHelpEvent *helpEvent = static_cast<QHelpEvent*>(event);
        QModelIndex index = indexAt(helpEvent->pos());

        if (index.isValid()) {
            switch (index.column()) {
            case PackagesColumnIndex::Name:
            case PackagesColumnIndex::Layer:
            case PackagesColumnIndex::Version:
                {
                    QString text = index.data(Qt::DisplayRole).toString();
                    QToolTip::showText(helpEvent->globalPos(), text, this);
                }
                break;
            case PackagesColumnIndex::CVEReportID:
                {
                    QString link = QString("%1%2").arg(optionsManager.getOptionsParameters().nvdRootURL, index.data(Qt::DisplayRole).toString());
                    QToolTip::showText(helpEvent->globalPos(), link, this);
                }
                break;
            default:

                break;
            }
        } else {
            QToolTip::hideText();
            event->ignore();
        }
        return true;
    }
    return QTableView::viewportEvent(event);
}

QCVEsTableView::QCVEsTableView(QSqlQueryModel *sqlQueryModel, QWidget* parent):
    QSqlTableView(sqlQueryModel, parent)
{
}

QCVEsTableView::~QCVEsTableView() = default;

bool QCVEsTableView::viewportEvent(QEvent *event) {
    if (event->type() == QEvent::ToolTip) {
        QHelpEvent *helpEvent = static_cast<QHelpEvent*>(event);
        QModelIndex index = indexAt(helpEvent->pos());

        if (index.isValid()) {
            switch (index.column()) {
            case CVEsColumnIndex::PackageName:
            case CVEsColumnIndex::PackageLayer:
            case CVEsColumnIndex::PackageVersion:
                {
                    QString text = index.data(Qt::DisplayRole).toString();
                    QToolTip::showText(helpEvent->globalPos(), text, this);
                }
                break;
            case CVEsColumnIndex::IssueCVEID:
                {
                    QString link = QString("%1%2").arg(optionsManager.getOptionsParameters().nvdRootURL, index.data(Qt::DisplayRole).toString());
                    QToolTip::showText(helpEvent->globalPos(), link, this);
                }
                break;
            case CVEsColumnIndex::CVEVectorString:
                {
                    QString vectorString = index.data(Qt::DisplayRole).toString();
                    QToolTip::showText(helpEvent->globalPos(), ReportData::decodeVectorString(vectorString), this);
                }
                break;
            case CVEsColumnIndex::CVESummary:
                {
                    QString text = index.data(Qt::DisplayRole).toString();
                    QToolTip::showText(helpEvent->globalPos(), "<p style='text-align: justify;'>" + text + "</p>", this);
                }
                break;
            default:
                break;
            }
        } else {
            QToolTip::hideText();
            event->ignore();
        }
        return true;
    }
    return QTableView::viewportEvent(event);
}

QNVDsTableView::QNVDsTableView(QSqlQueryModel *sqlQueryModel, QWidget* parent):
    QSqlTableView(sqlQueryModel, parent)
{
}

QNVDsTableView::~QNVDsTableView() = default;

bool QNVDsTableView::viewportEvent(QEvent *event) {
    if (event->type() == QEvent::ToolTip) {
        QHelpEvent *helpEvent = static_cast<QHelpEvent*>(event);
        QModelIndex index = indexAt(helpEvent->pos());

        if (index.isValid()) {
            switch (index.column()) {
            case NVDsColumnIndex::NVDID:
                {
                    QString link = QString("%1%2").arg(optionsManager.getOptionsParameters().nvdRootURL, index.data(Qt::DisplayRole).toString());
                    QToolTip::showText(helpEvent->globalPos(), link, this);
                }
                break;
            case NVDsColumnIndex::Summary:
                {
                    QString text = index.data(Qt::DisplayRole).toString();
                    QToolTip::showText(helpEvent->globalPos(), "<p style='text-align: justify;'>" + text + "</p>", this);
                }
                break;
            case NVDsColumnIndex::VectorString:
            {
                QString vectorString = index.data(Qt::DisplayRole).toString();
                QToolTip::showText(helpEvent->globalPos(), ReportData::decodeVectorString(vectorString), this);
            }
            break;
            default:
                break;
            }
        } else {
            QToolTip::hideText();
            event->ignore();
        }
        return true;
    }
    return QTableView::viewportEvent(event);
}

QProductsTableView::QProductsTableView(QSqlQueryModel *sqlQueryModel, QWidget* parent):
    QSqlTableView(sqlQueryModel, parent)
{
}

QProductsTableView::~QProductsTableView() = default;

bool QProductsTableView::viewportEvent(QEvent *event) {
    if (event->type() == QEvent::ToolTip) {
        QHelpEvent *helpEvent = static_cast<QHelpEvent*>(event);
        QModelIndex index = indexAt(helpEvent->pos());

        if (index.isValid()) {
            switch (index.column()) {
            case ProductsColumnIndex::Vendor:
            case ProductsColumnIndex::Product:
                {
                    QString text = index.data(Qt::DisplayRole).toString();
                    QToolTip::showText(helpEvent->globalPos(), text, this);
                }
                break;
            default:
                break;
            }
        } else {
            QToolTip::hideText();
            event->ignore();
        }
        return true;
    }
    return QTableView::viewportEvent(event);
}